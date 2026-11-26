"""Derived OpenSearch index of IOCs (docs/DATA_MODEL.md "OpenSearch index sentinel-iocs-v1").

Postgres stays the source of truth (every API read is served from it); this module only mirrors ``iocs`` into
OpenSearch over its REST API with httpx. It is active only when ``settings.opensearch_url`` is set.

* ``settings.opensearch_index`` is the **alias** (default ``sentinel-iocs``). The concrete index is
  ``<alias>-v<MAPPING_VERSION>`` on first creation and ``<alias>-v<MAPPING_VERSION>-<UTC stamp>`` after a full
  rebuild, which builds a fresh index and swaps the alias atomically (zero-downtime reindex).
* Incremental writes go through the alias with ``require_alias=true``, so a missing alias can never auto-create
  a dynamically mapped index under the alias name; on ``index_not_found_exception`` the client creates the
  index (``ensure_index``) and retries once.
* Writes are ``_bulk`` upserts (``index`` actions keyed by the IOC id) in chunks of ``BULK_CHUNK``.
* Errors raise ``OpenSearchError``; messages carry the method, path, status and error type only (never the base
  URL or credentials).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import uuid
from collections.abc import AsyncIterator, Iterable, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any

import httpx
from sqlalchemy import Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.core.http import FetchResult, ResponseTooLarge, request_with_retries
from app.intel.search import sources_column
from app.models import EventOutbox, Ioc, utcnow

logger = logging.getLogger(__name__)

MAPPING_VERSION = 1
BULK_CHUNK = 500
INDEXED_EVENTS = ("ioc.created", "ioc.updated")
CATCH_UP_MARGIN = dt.timedelta(minutes=5)  # clock skew between the rebuild and the dispatcher hosts
REINDEX_LOCK_KEY = int.from_bytes(hashlib.sha256(b"sentinel:ioc-reindex").digest()[:8], "big", signed=True)
_INDEX_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,200}$")
_KEYWORD_FIELDS = (
    "id",
    "type",
    "status",
    "tlp",
    "tags",
    "sources",
    "threat_types",
    "malware_families",
    "attack_techniques",
)
_DATE_FIELDS = ("first_seen", "last_seen", "expires_at")


def _mapping_properties() -> dict[str, Any]:
    props: dict[str, Any] = {name: {"type": "keyword"} for name in _KEYWORD_FIELDS}
    props["value"] = {
        "type": "keyword",
        "fields": {"text": {"type": "text", "analyzer": "ioc_edge_ngram", "search_analyzer": "ioc_words"}},
    }
    props["confidence"] = {"type": "short"}
    props.update({name: {"type": "date"} for name in _DATE_FIELDS})
    return props


INDEX_BODY: dict[str, Any] = {
    "settings": {
        "analysis": {
            "tokenizer": {
                # "c2.evil.example" -> c2, ev, evi, evil, ex, exa, ... (prefixes of every label / path word)
                "ioc_edge_ngram": {
                    "type": "edge_ngram",
                    "min_gram": 2,
                    "max_gram": 24,
                    "token_chars": ["letter", "digit"],
                },
                "ioc_words": {"type": "pattern", "pattern": "[^\\p{L}\\p{Nd}]+"},
            },
            "analyzer": {
                "ioc_edge_ngram": {"type": "custom", "tokenizer": "ioc_edge_ngram", "filter": ["lowercase"]},
                "ioc_words": {"type": "custom", "tokenizer": "ioc_words", "filter": ["lowercase"]},
            },
        }
    },
    "mappings": {"dynamic": "strict", "properties": _mapping_properties()},
}


class OpenSearchError(Exception):
    """An OpenSearch request failed (the outbox retries handler failures with backoff)."""


@dataclass(frozen=True)
class BulkResult:
    indexed: int = 0
    deleted: int = 0

    def __add__(self, other: BulkResult) -> BulkResult:
        return BulkResult(self.indexed + other.indexed, self.deleted + other.deleted)


def enabled(settings: Settings | None = None) -> bool:
    return bool((settings or get_settings()).opensearch_url)


def _iso(value: dt.datetime) -> str:
    return (value if value.tzinfo else value.replace(tzinfo=dt.UTC)).isoformat()


def document_for(ioc: Any, sources: Sequence[str] | None) -> dict[str, Any]:
    """Index document for an ``iocs`` row (ORM object or Core row); ``sources`` are the reporting feed keys."""
    return {
        "id": str(ioc.id),
        "type": ioc.type,
        "value": ioc.value,
        "status": ioc.status,
        "confidence": int(ioc.confidence),
        "tlp": ioc.tlp,
        "first_seen": _iso(ioc.first_seen),
        "last_seen": _iso(ioc.last_seen),
        "expires_at": _iso(ioc.expires_at),
        "tags": list(ioc.tags or []),
        "sources": list(sources or []),
        "threat_types": list(ioc.threat_types or []),
        "malware_families": list(ioc.malware_families or []),
        "attack_techniques": list(ioc.attack_techniques or []),
    }


def _checked(name: str) -> str:
    if not _INDEX_NAME.match(name):
        raise ValueError("invalid OpenSearch index name")
    return name


def _error_type(result: FetchResult) -> str:
    try:
        error = result.json().get("error")
    except (ValueError, AttributeError):
        return ""
    if isinstance(error, dict):
        return str(error.get("type") or "")
    return ""


def _ndjson(actions: Sequence[tuple[str, str, str, dict[str, Any] | None]]) -> bytes:
    lines: list[str] = []
    for action, index, doc_id, source in actions:
        lines.append(json.dumps({action: {"_index": index, "_id": doc_id}}))
        if source is not None:
            lines.append(json.dumps(source, separators=(",", ":")))
    return ("\n".join(lines) + "\n").encode()


Action = tuple[str, str, str, dict[str, Any] | None]


class OpenSearchClient:
    """Minimal async OpenSearch REST client for the IOC index; use as ``async with OpenSearchClient(...)``."""

    def __init__(
        self,
        base_url: str,
        *,
        alias: str,
        username: str | None = None,
        password: str | None = None,
        verify: bool = True,
        timeout: float = 30.0,
    ) -> None:
        if not _INDEX_NAME.match(alias):
            raise ValueError("invalid OpenSearch index alias")
        self.base_url = base_url.rstrip("/")
        self.alias = alias
        self.base_index = f"{alias}-v{MAPPING_VERSION}"
        self._auth = httpx.BasicAuth(username, password or "") if username else None
        self._verify = verify
        self._timeout = timeout
        self._http: httpx.AsyncClient | None = None

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> OpenSearchClient | None:
        s = settings or get_settings()
        if not s.opensearch_url:
            return None
        return cls(
            s.opensearch_url,
            alias=s.opensearch_index,
            username=s.opensearch_username,
            password=s.opensearch_password.get_secret_value() if s.opensearch_password else None,
            verify=s.opensearch_verify_tls,
            timeout=s.http_timeout_seconds,
        )

    async def __aenter__(self) -> OpenSearchClient:
        self._http = httpx.AsyncClient(
            base_url=self.base_url,
            auth=self._auth,
            verify=self._verify,
            timeout=httpx.Timeout(self._timeout),
            follow_redirects=False,
            headers={"User-Agent": get_settings().user_agent, "Accept": "application/json"},
        )
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    # ------------------------------------------------------------------ transport

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        content: bytes | None = None,
        params: dict[str, str] | None = None,
        allow: tuple[int, ...] = (),
    ) -> FetchResult:
        if self._http is None:
            raise RuntimeError("OpenSearchClient must be used as an async context manager")
        kwargs: dict[str, Any] = {"params": params}
        if content is not None:
            kwargs["content"] = content
            kwargs["headers"] = {"Content-Type": "application/x-ndjson"}
        elif json_body is not None:
            kwargs["json"] = json_body
        try:
            result = await request_with_retries(self._http, method, path, attempts=3, **kwargs)
        except (httpx.HTTPError, ResponseTooLarge) as exc:
            raise OpenSearchError(f"OpenSearch {method} {path} failed: {type(exc).__name__}") from exc
        if not result.ok and result.status_code not in allow:
            detail = _error_type(result)
            raise OpenSearchError(
                f"OpenSearch {method} {path} failed: HTTP {result.status_code}" + (f" {detail}" if detail else "")
            )
        return result

    # ------------------------------------------------------------------ index management

    async def alias_indices(self) -> list[str]:
        """Concrete indices behind the alias (empty when the alias does not exist)."""
        result = await self._request("GET", f"/_alias/{self.alias}", allow=(404,))
        if result.status_code == 404:
            return []
        return sorted(result.json())

    async def ensure_index(self) -> list[str]:
        """Create ``<alias>-v1`` with the mapping and the alias unless the alias already exists."""
        indices = await self.alias_indices()
        if indices:
            return indices
        body = {**INDEX_BODY, "aliases": {self.alias: {}}}
        result = await self._request("PUT", f"/{self.base_index}", json_body=body, allow=(400,))
        if result.status_code == 400:
            if _error_type(result) != "resource_already_exists_exception":
                raise OpenSearchError(f"OpenSearch PUT /{self.base_index} failed: HTTP 400 {_error_type(result)}")
            await self._request(
                "POST", "/_aliases", json_body={"actions": [{"add": {"index": self.base_index, "alias": self.alias}}]}
            )
        return [self.base_index]

    async def create_index(self, name: str) -> None:
        """Create a concrete index with the mapping (no alias: a rebuild attaches it once fully loaded)."""
        await self._request("PUT", f"/{_checked(name)}", json_body=INDEX_BODY)

    async def delete_index(self, name: str) -> None:
        await self._request("DELETE", f"/{_checked(name)}", allow=(404,))

    async def refresh(self, name: str) -> None:
        await self._request("POST", f"/{_checked(name)}/_refresh")

    async def swap_alias(self, new_index: str, old_indices: Sequence[str]) -> None:
        """Point the alias at ``new_index`` only, atomically (a single ``_aliases`` call)."""
        actions: list[dict[str, Any]] = [{"remove": {"index": name, "alias": self.alias}} for name in old_indices]
        actions.append({"add": {"index": _checked(new_index), "alias": self.alias}})
        await self._request("POST", "/_aliases", json_body={"actions": actions})

    # ------------------------------------------------------------------ documents

    async def index_documents(self, docs: Sequence[dict[str, Any]], *, index: str | None = None) -> BulkResult:
        """Upsert documents (``index`` actions keyed by ``doc["id"]``) into the alias or a concrete index."""
        return await self.bulk([("index", index or self.alias, str(d["id"]), d) for d in docs], via_alias=index is None)

    async def delete_documents(self, ids: Sequence[str], *, index: str | None = None) -> BulkResult:
        """Delete documents; deleting a missing document is not an error."""
        return await self.bulk([("delete", index or self.alias, str(i), None) for i in ids], via_alias=index is None)

    async def bulk(self, actions: Sequence[Action], *, via_alias: bool) -> BulkResult:
        total = BulkResult()
        for start in range(0, len(actions), BULK_CHUNK):
            total += await self._bulk_chunk(actions[start : start + BULK_CHUNK], via_alias=via_alias, retry=True)
        return total

    async def _bulk_chunk(self, actions: Sequence[Action], *, via_alias: bool, retry: bool) -> BulkResult:
        result = await self._request(
            "POST", "/_bulk", content=_ndjson(actions), params={"require_alias": "true"} if via_alias else None
        )
        items = result.json().get("items") or []
        if len(items) != len(actions):
            raise OpenSearchError(f"OpenSearch bulk: expected {len(actions)} results, got {len(items)}")
        ok = BulkResult()
        failed: list[tuple[Action, str]] = []
        for action, item in zip(actions, items, strict=True):
            body: Any = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            error = body.get("error") if isinstance(body, dict) else "malformed"
            if error:
                failed.append((action, str(error.get("type", "error")) if isinstance(error, dict) else "error"))
            elif action[0] == "delete":
                ok += BulkResult(deleted=1)
            else:
                ok += BulkResult(indexed=1)
        if failed and via_alias and retry and all(kind == "index_not_found_exception" for _, kind in failed):
            await self.ensure_index()
            return ok + await self._bulk_chunk([a for a, _ in failed], via_alias=via_alias, retry=False)
        if failed:
            kinds = ", ".join(sorted({kind for _, kind in failed}))
            raise OpenSearchError(f"OpenSearch bulk: {len(failed)} of {len(actions)} actions failed ({kinds})")
        return ok


# --------------------------------------------------------------------------- Postgres -> documents

_DOC_COLUMNS = (
    Ioc.id,
    Ioc.type,
    Ioc.value,
    Ioc.status,
    Ioc.confidence,
    Ioc.tlp,
    Ioc.first_seen,
    Ioc.last_seen,
    Ioc.expires_at,
    Ioc.tags,
    Ioc.threat_types,
    Ioc.malware_families,
    Ioc.attack_techniques,
)


def _documents_query() -> Select[*tuple[Any, ...]]:
    return select(*_DOC_COLUMNS, sources_column().label("sources"))


async def load_documents(session: AsyncSession, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
    rows = await session.execute(_documents_query().where(Ioc.id.in_(ids)))
    return {row.id: document_for(row, row.sources) for row in rows}


async def iter_documents(session: AsyncSession, *, batch_size: int = 1000) -> AsyncIterator[list[dict[str, Any]]]:
    """Every IOC as an index document, in id order (keyset pagination, one query per batch)."""
    after: uuid.UUID | None = None
    while True:
        stmt = _documents_query().order_by(Ioc.id).limit(batch_size)
        if after is not None:
            stmt = stmt.where(Ioc.id > after)
        rows = (await session.execute(stmt)).all()
        if not rows:
            return
        yield [document_for(row, row.sources) for row in rows]
        if len(rows) < batch_size:
            return
        after = rows[-1].id


async def index_iocs(session: AsyncSession, client: OpenSearchClient, ids: Iterable[uuid.UUID]) -> BulkResult:
    """Mirror the given IOCs from Postgres: upsert the rows that exist, delete the documents of vanished ones."""
    wanted = list(dict.fromkeys(ids))
    if not wanted:
        return BulkResult()
    docs = await load_documents(session, wanted)
    result = await client.index_documents(list(docs.values()))
    return result + await client.delete_documents([str(i) for i in wanted if i not in docs])


# --------------------------------------------------------------------------- full rebuild


@dataclass(frozen=True)
class ReindexResult:
    status: str  # "ok" | "skipped" (another rebuild holds the lock) | "disabled"
    index: str | None = None
    indexed: int = 0
    caught_up: int = 0
    removed: tuple[str, ...] = ()


async def _catch_up_ids(session: AsyncSession, since: dt.datetime) -> list[uuid.UUID]:
    """IOCs whose outbox events were delivered after ``since`` or are still in flight (possibly written to the
    index the alias pointed at before the swap)."""
    rows = await session.execute(
        select(EventOutbox.entity_id)
        .where(
            EventOutbox.event_type.in_(INDEXED_EVENTS),
            or_(EventOutbox.status == "pending", EventOutbox.processed_at >= since),
        )
        .group_by(EventOutbox.entity_id)
        .order_by(func.min(EventOutbox.id))
    )
    ids: list[uuid.UUID] = []
    for (entity_id,) in rows:
        try:
            ids.append(uuid.UUID(entity_id))
        except ValueError:
            continue
    return ids


async def reindex_all(
    session: AsyncSession, client: OpenSearchClient, *, now: dt.datetime | None = None, batch_size: int = 1000
) -> ReindexResult:
    """Full rebuild with zero downtime.

    1. fresh concrete index ``<alias>-v1-<UTC stamp>`` with the mapping, loaded from Postgres in id order;
    2. refresh, then swap the alias to it atomically (searches never see a partial index);
    3. catch-up: re-sync IOCs whose ``ioc.created``/``ioc.updated`` events were delivered during the load or are
       still pending, because those writes may have landed in the old index;
    4. drop the indices the alias pointed at before.
    A failure before the swap deletes the new index and leaves the alias untouched. A transaction-scoped advisory
    lock makes concurrent rebuilds skip.
    """
    if not await session.scalar(select(func.pg_try_advisory_xact_lock(REINDEX_LOCK_KEY))):
        return ReindexResult(status="skipped")
    started = now or utcnow()
    new_index = f"{client.base_index}-{started.astimezone(dt.UTC):%Y%m%d%H%M%S}"
    await client.create_index(new_index)
    try:
        indexed = 0
        async for docs in iter_documents(session, batch_size=batch_size):
            indexed += (await client.index_documents(docs, index=new_index)).indexed
        await client.refresh(new_index)
        old = [name for name in await client.alias_indices() if name != new_index]
        await client.swap_alias(new_index, old)
    except BaseException:
        try:
            await client.delete_index(new_index)
        except OpenSearchError:
            logger.warning("could not remove the partial OpenSearch index", extra={"index": new_index})
        raise
    caught = await _catch_up_ids(session, started - CATCH_UP_MARGIN)
    await index_iocs(session, client, caught)
    for name in old:
        await client.delete_index(name)
    logger.info("OpenSearch rebuild finished", extra={"index": new_index, "indexed": indexed, "caught_up": len(caught)})
    return ReindexResult(status="ok", index=new_index, indexed=indexed, caught_up=len(caught), removed=tuple(old))
