"""NVD CVE API 2.0 connector (https://nvd.nist.gov/developers/vulnerabilities).

* Incremental by ``lastModStartDate``/``lastModEndDate`` (windows of at most 120 days; the first run covers the
  last 7 days), ``startIndex`` pagination with ``resultsPerPage=2000``, optional ``apiKey`` *header*.
* Pacing between requests: 6 s without a key (5 requests / 30 s), 0.6 s with one (50 / 30 s). NVD answers
  403 when the rolling limit is exceeded; that is retried after 30 s.
* One ``Batch`` per page. ``{"last_mod_end": iso}`` is attached only to the final page of each window, so a
  failed run resumes from the last fully ingested window.
* ``NvdCveLookup`` fetches single CVEs (``cveId=``) for the KEV backfill, reusing the same parser.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
from collections.abc import AsyncIterator, Iterable
from decimal import Decimal, InvalidOperation
from typing import Any, ClassVar

from app.core.http import FetchResult, request_with_retries
from app.feeds.base import Batch, FeedContext, VulnerabilityObservation
from app.vulns.common import FeedFormatError, Sleep, clean_text, cwe_ids, normalize_cve_id, parse_date
from app.vulns.cpe import RANGE_KEYS

logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"
PAGE_SIZE = 2000
MAX_WINDOW = dt.timedelta(days=120)
FIRST_RUN_LOOKBACK = dt.timedelta(days=7)
DELAY_WITHOUT_KEY = 6.0
DELAY_WITH_KEY = 0.6
RATE_LIMIT_RETRIES = 2
RATE_LIMIT_BACKOFF = 30.0
MAX_REFERENCES = 50
CVSS_METRICS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))
SEVERITIES = frozenset({"none", "low", "medium", "high", "critical"})


class NvdApiError(Exception):
    def __init__(self, status_code: int, message: str | None = None) -> None:
        self.status_code = status_code
        detail = f": {message[:200]}" if message else ""
        super().__init__(f"NVD API returned HTTP {status_code}{detail}")


def nvd_timestamp(value: dt.datetime) -> str:
    """Extended ISO-8601 in UTC with milliseconds, e.g. ``2026-11-25T10:00:00.000Z``."""
    utc = value.astimezone(dt.UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def parse_nvd_datetime(value: Any) -> dt.datetime | None:
    """NVD timestamps carry no offset and are UTC (``2024-04-12T08:15:06.230``)."""
    text = clean_text(value)
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)


def _score(value: Any) -> Decimal | None:
    try:
        score = Decimal(str(value)).quantize(Decimal("0.1"))
    except (InvalidOperation, ValueError):
        return None
    return score if Decimal(0) <= score <= Decimal(10) else None


def severity_from_score(score: Decimal, version: str) -> str:
    if version == "2.0":
        return "low" if score < 4 else "medium" if score < 7 else "high"
    if score == 0:
        return "none"
    return "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"


def select_cvss(metrics: Any) -> tuple[str, Decimal, str | None, str] | None:
    """Best CVSS: v4.0 -> v3.1 -> v3.0 -> v2, ``Primary`` before ``Secondary`` within a version.

    Returns ``(version, score, vector, lower-case severity)``.
    """
    if not isinstance(metrics, dict):
        return None
    for key, default_version in CVSS_METRICS:
        entries = [m for m in metrics.get(key) or () if isinstance(m, dict) and isinstance(m.get("cvssData"), dict)]
        for metric in sorted(entries, key=lambda m: 0 if m.get("type") == "Primary" else 1):
            data = metric["cvssData"]
            score = _score(data.get("baseScore"))
            if score is None:
                continue
            version = clean_text(data.get("version")) or default_version
            # v3.x/v4.0 carry baseSeverity inside cvssData, v2 on the metric itself
            severity = (clean_text(data.get("baseSeverity")) or clean_text(metric.get("baseSeverity")) or "").lower()
            if severity not in SEVERITIES:
                severity = severity_from_score(score, version)
            return version, score, clean_text(data.get("vectorString")), severity
    return None


def _english_description(descriptions: Any) -> str | None:
    for item in descriptions or ():
        if isinstance(item, dict) and item.get("lang") == "en":
            text = clean_text(item.get("value"))
            if text:
                return text
    return None


def _weakness_ids(weaknesses: Any) -> tuple[str, ...]:
    values = (
        d.get("value")
        for w in weaknesses or ()
        if isinstance(w, dict)
        for d in w.get("description") or ()
        if isinstance(d, dict)
    )
    return cwe_ids(values)


def _cpe_criteria(configurations: Any) -> tuple[dict[str, Any], ...]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for conf in configurations or ():
        for node in (conf.get("nodes") or ()) if isinstance(conf, dict) else ():
            for match in (node.get("cpeMatch") or ()) if isinstance(node, dict) else ():
                criteria = clean_text(match.get("criteria")) if isinstance(match, dict) else None
                if not criteria:
                    continue
                entry: dict[str, Any] = {"criteria": criteria, "vulnerable": bool(match.get("vulnerable", False))}
                for key in RANGE_KEYS:
                    if clean_text(match.get(key)):
                        entry[key] = clean_text(match.get(key))
                fingerprint = json.dumps(entry, sort_keys=True)
                if fingerprint not in seen:
                    seen.add(fingerprint)
                    out.append(entry)
    return tuple(out)


def _reference_urls(references: Any) -> tuple[str, ...]:
    urls: dict[str, None] = {}
    for ref in references or ():
        url = clean_text(ref.get("url")) if isinstance(ref, dict) else None
        if url and url.lower().startswith(("https://", "http://")) and len(url) <= 2048:
            urls.setdefault(url, None)
        if len(urls) >= MAX_REFERENCES:
            break
    return tuple(urls)


def parse_cve(cve: Any) -> VulnerabilityObservation | None:
    """Map one NVD ``cve`` object. Absent data is ``None`` ("not provided"), never an empty value."""
    if not isinstance(cve, dict):
        return None
    cve_id = normalize_cve_id(cve.get("id"))
    if not cve_id:
        return None
    cvss = select_cvss(cve.get("metrics"))
    kev_added = parse_date(cve.get("cisaExploitAdd"))
    return VulnerabilityObservation(
        cve_id=cve_id,
        published=parse_nvd_datetime(cve.get("published")),
        last_modified=parse_nvd_datetime(cve.get("lastModified")),
        description=_english_description(cve.get("descriptions")),
        cvss_version=cvss[0] if cvss else None,
        cvss_score=cvss[1] if cvss else None,
        cvss_vector=cvss[2] if cvss else None,
        cvss_severity=cvss[3] if cvss else None,
        cwe_ids=_weakness_ids(cve.get("weaknesses")) or None,
        cpe_criteria=_cpe_criteria(cve.get("configurations")) or None,
        reference_urls=_reference_urls(cve.get("references")) or None,
        kev=True if kev_added else None,
        kev_date_added=kev_added,
        kev_due_date=parse_date(cve.get("cisaActionDue")),
        kev_required_action=clean_text(cve.get("cisaRequiredAction")),
        kev_name=clean_text(cve.get("cisaVulnerabilityName")),
    )


def parse_items(items: Iterable[Any]) -> list[VulnerabilityObservation]:
    observations = []
    for item in items:
        obs = parse_cve(item.get("cve")) if isinstance(item, dict) else None
        if obs is not None:
            observations.append(obs)
    return observations


def _windows(start: dt.datetime, end: dt.datetime) -> Iterable[tuple[dt.datetime, dt.datetime]]:
    while start < end:
        stop = min(end, start + MAX_WINDOW)
        yield start, stop
        start = stop


class _Pacer:
    """Sleeps ``delay`` before every request but the first."""

    def __init__(self, delay: float, sleep: Sleep) -> None:
        self.delay = delay
        self._sleep = sleep
        self._started = False

    async def wait(self) -> None:
        if self._started:
            await self._sleep(self.delay)
        self._started = True


class _NvdBase:
    key: ClassVar[str] = "nvd"

    def __init__(self, *, sleep: Sleep = asyncio.sleep, url: str = NVD_URL) -> None:
        self.url = url
        self._sleep = sleep

    def _pacer(self, ctx: FeedContext) -> _Pacer:
        return _Pacer(DELAY_WITH_KEY if ctx.api_key else DELAY_WITHOUT_KEY, self._sleep)

    async def _get(self, ctx: FeedContext, params: dict[str, Any], pacer: _Pacer) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if ctx.api_key:
            headers["apiKey"] = ctx.api_key
        result: FetchResult | None = None
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            await pacer.wait()
            result = await request_with_retries(
                ctx.client, "GET", self.url, params=params, headers=headers, sleep=self._sleep
            )
            if result.status_code == 403 and attempt < RATE_LIMIT_RETRIES:
                logger.info("NVD rate limit reached; backing off", extra={"attempt": attempt + 1})
                await self._sleep(RATE_LIMIT_BACKOFF)
                continue
            break
        assert result is not None
        if not result.ok:
            raise NvdApiError(result.status_code, clean_text(result.headers.get("message")))
        try:
            doc = result.json()
        except ValueError:
            raise FeedFormatError("NVD API response is not valid JSON") from None
        if (
            not isinstance(doc, dict)
            or not isinstance(doc.get("totalResults"), int)
            or not isinstance(doc.get("vulnerabilities"), list)
        ):
            raise FeedFormatError("NVD API response lacks totalResults/vulnerabilities")
        return doc


class NvdConnector(_NvdBase):
    def __init__(self, *, sleep: Sleep = asyncio.sleep, url: str = NVD_URL, page_size: int = PAGE_SIZE) -> None:
        super().__init__(sleep=sleep, url=url)
        self.page_size = page_size

    @staticmethod
    def _start(ctx: FeedContext) -> dt.datetime:
        raw = ctx.cursor.get("last_mod_end") if isinstance(ctx.cursor, dict) else None
        if isinstance(raw, str):
            try:
                parsed = dt.datetime.fromisoformat(raw)
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)
            except ValueError:
                logger.warning("ignoring unreadable NVD cursor", extra={"source_key": ctx.source_key})
        return ctx.now - FIRST_RUN_LOOKBACK

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        pacer = self._pacer(ctx)
        for window_start, window_end in _windows(self._start(ctx), ctx.now):
            index = 0
            while True:
                params = {
                    "lastModStartDate": nvd_timestamp(window_start),
                    "lastModEndDate": nvd_timestamp(window_end),
                    "startIndex": index,
                    "resultsPerPage": self.page_size,
                }
                doc = await self._get(ctx, params, pacer)
                items = doc["vulnerabilities"]
                index += len(items)
                last_page = not items or index >= doc["totalResults"]
                yield Batch(
                    vulnerabilities=parse_items(items),
                    fetched=len(items),
                    cursor={"last_mod_end": window_end.isoformat()} if last_page else None,
                )
                if last_page:
                    break


class NvdCveLookup(_NvdBase):
    """Fetch specific CVEs one by one (``cveId=``); used by the KEV backfill. Never moves the cursor."""

    def __init__(self, cve_ids: Iterable[str], *, sleep: Sleep = asyncio.sleep, url: str = NVD_URL) -> None:
        super().__init__(sleep=sleep, url=url)
        self.cve_ids = list(cve_ids)

    async def fetch(self, ctx: FeedContext) -> AsyncIterator[Batch]:
        pacer = self._pacer(ctx)
        for cve_id in self.cve_ids:
            doc = await self._get(ctx, {"cveId": cve_id}, pacer)
            items = doc["vulnerabilities"]
            yield Batch(vulnerabilities=parse_items(items), fetched=len(items))
