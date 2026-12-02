"""Feed connector framework: the contract between connectors, the runner and sinks.

    beat/API -> runner (app/feeds/runner.py) -> Connector.fetch(ctx) yields Batch -> sinks persist -> commit

* **Connectors** talk to one external source and yield ``Batch`` objects of normalized observations.
  They never touch the database. They get everything they need from ``FeedContext`` (cursor, API key,
  integration config, a shared ``httpx.AsyncClient``); use ``app.core.http.request_with_retries``/``fetch``
  so size caps and retries apply. They must not log the API key or URLs containing it.
* **The runner** owns everything around a run: lock per source, ``ProcessingRecord`` (lawful basis from the
  ``feed_sources`` row) + ``FeedRun`` lifecycle, API key lookup through ``app.core.integrations``, calling
  sinks per batch in its own transaction, persisting ``Batch.cursor`` after each committed batch, failure
  accounting (``consecutive_failures``, ``feed.failed`` outbox event) and the ``feed.run_finished`` realtime
  message.
* **Sinks** persist one kind of observation inside the runner's transaction and return ``SinkCounts``.
  ``"indicator"`` is provided by ``app.intel``, ``"vulnerability"`` by ``app.vulns``, ``"report"`` by
  ``app.regional``. A batch is applied sink by sink in ``SINK_ORDER``. Sinks emit domain events
  (``ioc.created``, ``vuln.kev_added``, ``regional.item_created`` ...) via ``app.core.events.emit`` in the same
  transaction.
* **Sources and connectors.** One connector type serves many sources: the runner resolves the connector from
  ``feed_sources.connector`` (the built-in feeds are their own connector) and passes the source's non-secret
  ``feed_sources.config`` as ``FeedContext.source_config``. Cursor, lock, run, processing record and health
  counters stay per source.

Registration: each package that provides connectors/sinks exposes ``app/<pkg>/connectors.py`` (module or
package) whose import registers them via ``register_connector`` / ``register_sink``. ``load_plugins()``
imports all of them through ``app.core.discovery``.

Data minimization: indicator and vulnerability observations carry indicators and vulnerability facts only.
Connectors drop reporter names/emails, free-text comments and any e-mail-address indicators before yielding.
Report observations carry published text in memory only; the report sink masks it before storage.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any, ClassVar, Literal, Protocol

if TYPE_CHECKING:
    import httpx
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models import FeedRun, FeedSource


@dataclass(frozen=True)
class IndicatorObservation:
    """One observable as reported by a source. ``value`` may be raw/defanged; the sink canonicalizes it and
    counts it as ``rejected`` if invalid (bogon IP, malformed URL, wrong hash length ...)."""

    type: Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]
    value: str
    first_seen: dt.datetime | None = None
    last_seen: dt.datetime | None = None
    confidence: int | None = None  # feed-provided 0..100; None -> feed_sources.default_confidence
    source_ref: str | None = None  # identifier at the source (URLhaus id, OTX pulse id, MISP event uuid ...)
    threat_types: tuple[str, ...] = ()  # lower_snake_case, e.g. "botnet_cc", "payload_delivery", "phishing"
    malware_families: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    attack_techniques: tuple[str, ...] = ()  # "T1566" / "T1566.001"; validated by the sink
    tlp: str | None = None  # None -> feed_sources.default_tlp
    ttl_seconds: int | None = None  # override of the per-type TTL (e.g. URLhaus offline URL -> 7 days)
    context: dict[str, Any] = field(default_factory=dict)  # small, non-personal source context


@dataclass(frozen=True)
class VulnerabilityObservation:
    """Facts about one CVE from one source. ``None`` means "not provided by this source": sinks never
    overwrite a stored value with ``None`` (NVD and CISA KEV each provide a subset of the fields)."""

    cve_id: str
    published: dt.datetime | None = None
    last_modified: dt.datetime | None = None
    description: str | None = None
    cvss_version: str | None = None  # "4.0" | "3.1" | "3.0" | "2.0"
    cvss_score: Decimal | None = None
    cvss_vector: str | None = None
    cvss_severity: str | None = None  # lower-case: none|low|medium|high|critical
    cwe_ids: tuple[str, ...] | None = None
    cpe_criteria: tuple[dict[str, Any], ...] | None = (
        None  # NVD cpeMatch entries (criteria, vulnerable, version ranges)
    )
    reference_urls: tuple[str, ...] | None = None
    kev: bool | None = None  # True = listed in CISA KEV
    kev_date_added: dt.date | None = None
    kev_due_date: dt.date | None = None
    kev_ransomware: str | None = None  # "Known" | "Unknown"
    kev_required_action: str | None = None
    kev_vendor: str | None = None
    kev_product: str | None = None
    kev_name: str | None = None


@dataclass(frozen=True)
class ReportObservation:
    """One published report (news item, advisory, vendor blog post, channel post) from a regional source.

    ``text`` is the raw body and lives in memory only: the ``report`` sink (``app.regional.sink``) normalizes and
    masks personal data (``app.core.redact``) before anything is stored, and never persists the raw text.
    """

    external_id: str | None  # stable id at the source (RSS guid, post id ...); None -> dedupe by URL only
    url: str | None
    title: str
    text: str
    published_at: dt.datetime | None = None
    language: str | None = None  # ISO 639-1 if the source says so
    media: list[Any] = field(default_factory=list)  # attachments (Stage 5); always empty for now
    extra: dict[str, Any] = field(default_factory=dict)  # small, non-personal source context


@dataclass
class Batch:
    indicators: list[IndicatorObservation] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityObservation] = field(default_factory=list)
    reports: list[ReportObservation] = field(default_factory=list)
    cursor: dict[str, Any] | None = None  # new feed_sources.cursor, persisted once this batch has committed
    fetched: int | None = None  # raw records read from the source; default = number of observations
    # connector counters (e.g. robots_disallowed, not_modified): summed into feed_runs.stats; small ints only
    stats: dict[str, int] = field(default_factory=dict)

    @property
    def fetched_count(self) -> int:
        if self.fetched is not None:
            return self.fetched
        return len(self.indicators) + len(self.vulnerabilities) + len(self.reports)

    def items(self, kind: SinkKind) -> list[Any]:
        """Observations of one sink kind (see ``SINK_ORDER``)."""
        if kind == "indicator":
            return list(self.indicators)
        if kind == "vulnerability":
            return list(self.vulnerabilities)
        return list(self.reports)


@dataclass
class FeedContext:
    source_key: str
    cursor: dict[str, Any]
    api_key: str | None  # plaintext from the integration secret; never log it
    config: dict[str, Any]  # non-secret integration config (e.g. MISP base_url)
    client: httpx.AsyncClient
    now: dt.datetime
    default_confidence: int
    run_id: Any = None
    source_config: dict[str, Any] = field(default_factory=dict)  # non-secret per-source settings (feed_sources.config)
    # plaintext secrets of the extra integrations a connector declares in ``integrations`` (e.g. the Telegram API
    # credentials and session); ``None`` when absent or disabled. Never log them; the runner scrubs them from errors.
    secrets: dict[str, str | None] = field(default_factory=dict)


class Connector(Protocol):
    key: ClassVar[str]  # a feed_sources.connector (see app.models.intel.CONNECTOR_KEYS)
    # Optional: ``integrations: ClassVar[tuple[str, ...]]`` names integrations whose secrets the runner loads into
    # ``FeedContext.secrets``. Optional: an exception with an int ``retry_after_seconds`` attribute ends the run as
    # failed and sets ``feed_sources.next_run_at`` (the scheduler waits until then).

    def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        """Async generator yielding batches (keep each batch <= ~2000 observations)."""
        ...


@dataclass
class SinkContext:
    session: AsyncSession
    source: FeedSource
    run: FeedRun
    now: dt.datetime


@dataclass
class SinkCounts:
    created: int = 0
    updated: int = 0
    rejected: int = 0
    allowlisted: int = 0

    def __iadd__(self, other: SinkCounts) -> SinkCounts:
        self.created += other.created
        self.updated += other.updated
        self.rejected += other.rejected
        self.allowlisted += other.allowlisted
        return self


SinkKind = Literal["indicator", "vulnerability", "report"]
SINK_ORDER: tuple[SinkKind, ...] = ("indicator", "vulnerability", "report")  # order in which a batch is applied
Sink = Callable[[SinkContext, Sequence[Any]], Awaitable[SinkCounts]]

CONNECTORS: dict[str, type[Connector]] = {}
SINKS: dict[str, Sink] = {}


def register_connector[C](cls: C) -> C:
    CONNECTORS[cls.key] = cls  # type: ignore[attr-defined,assignment]
    return cls


def register_sink(kind: SinkKind) -> Callable[[Sink], Sink]:
    def decorator(fn: Sink) -> Sink:
        SINKS[kind] = fn
        return fn

    return decorator


_plugins_loaded = False


def load_plugins() -> None:
    """Import every ``app/<pkg>/connectors`` module so connectors and sinks register (once)."""
    global _plugins_loaded
    if _plugins_loaded:
        return
    from app.core.discovery import import_app_modules

    import_app_modules("connectors")
    _plugins_loaded = True


def connector_available(connector: str) -> bool:
    """``True`` when a connector class for ``feed_sources.connector`` is registered (plugins loaded first)."""
    load_plugins()
    return connector in CONNECTORS
