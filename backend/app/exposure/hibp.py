"""Have I Been Pwned API v3 client (https://haveibeenpwned.com/API/v3).

* ``breached_domain(domain)``: ``GET /breacheddomain/{domain}`` -> ``{alias: [breach names]}`` (404 -> ``{}``).
  Keyed. HIBP answers only for domains verified on the subscription; callers must also only ever pass
  organization-owned, verified domains (see ``app.exposure.service``).
* ``subscribed_domains()``: ``GET /subscribeddomains`` (keyed).
* ``breaches()`` / ``breach(name)``: the public breach catalogue (no key needed, none is sent).

Every request carries ``user-agent`` (HIBP rejects anonymous clients) and, when keyed, ``hibp-api-key``.
429/502/503/504 are retried by ``app.core.http.request_with_retries`` honouring ``Retry-After``.
Errors are typed (``HibpInvalidKey`` = 401, ``HibpDomainNotVerified`` = 403, ``HibpRateLimited``) and carry a
short ``code``; the key travels only in a header, so it never appears in URLs, messages or logs.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from app.config import get_settings
from app.core.http import FetchResult, ResponseTooLarge, outbound_client, redact_url, request_with_retries

BASE_URL = "https://haveibeenpwned.com/api/v3"
BREACH_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class HibpError(Exception):
    """An HIBP call failed. Messages hold the status and a redacted URL only."""

    code = "hibp_error"

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class HibpInvalidKey(HibpError):
    """401: the API key is missing, malformed or not valid."""

    code = "invalid_key"


class HibpDomainNotVerified(HibpError):
    """403: the domain is not verified for this key (or the subscription cannot search it)."""

    code = "domain_not_verified"


class HibpRateLimited(HibpError):
    """429 after every retry."""

    code = "rate_limited"


class HibpFormatError(HibpError):
    """The response body did not have the documented shape."""

    code = "unexpected_response"


@dataclass(frozen=True)
class BreachRecord:
    """One entry of the HIBP breach model; ``description`` is HIBP's raw HTML (sanitize before display)."""

    name: str
    title: str
    domain: str | None
    breach_date: dt.date | None
    added_date: dt.datetime | None
    modified_date: dt.datetime | None
    pwn_count: int
    data_classes: tuple[str, ...]
    is_verified: bool
    is_fabricated: bool
    is_sensitive: bool
    is_retired: bool
    is_spam_list: bool
    is_malware: bool
    is_stealer_log: bool
    description: str | None


@dataclass(frozen=True)
class SubscribedDomain:
    domain_name: str
    pwn_count: int | None
    pwn_count_excluding_spam_lists: int | None
    pwn_count_excluding_spam_lists_at_last_subscription_renewal: int | None
    next_subscription_renewal: dt.datetime | None


# --------------------------------------------------------------------------- parsing


def _parse_datetime(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.replace(tzinfo=dt.UTC) if parsed.tzinfo is None else parsed.astimezone(dt.UTC)


def _parse_date(value: Any) -> dt.date | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return dt.date.fromisoformat(value[:10])
    except ValueError:
        return None


def _int_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _flag(entry: dict[str, Any], key: str) -> bool:
    return entry.get(key) is True


def parse_breach(entry: Any) -> BreachRecord | None:
    """Map one breach-model object; entries without a usable ``Name``/``Title`` are dropped (``None``)."""
    if not isinstance(entry, dict):
        return None
    name, title = entry.get("Name"), entry.get("Title")
    if not isinstance(name, str) or not BREACH_NAME_RE.fullmatch(name) or not isinstance(title, str):
        return None
    domain = entry.get("Domain")
    data_classes = entry.get("DataClasses")
    description = entry.get("Description")
    return BreachRecord(
        name=name,
        title=title[:300],
        domain=domain.strip().lower() or None if isinstance(domain, str) else None,
        breach_date=_parse_date(entry.get("BreachDate")),
        added_date=_parse_datetime(entry.get("AddedDate")),
        modified_date=_parse_datetime(entry.get("ModifiedDate")),
        pwn_count=max(0, _int_or_none(entry.get("PwnCount")) or 0),
        data_classes=tuple(c for c in data_classes if isinstance(c, str)) if isinstance(data_classes, list) else (),
        is_verified=_flag(entry, "IsVerified"),
        is_fabricated=_flag(entry, "IsFabricated"),
        is_sensitive=_flag(entry, "IsSensitive"),
        is_retired=_flag(entry, "IsRetired"),
        is_spam_list=_flag(entry, "IsSpamList"),
        is_malware=_flag(entry, "IsMalware"),
        is_stealer_log=_flag(entry, "IsStealerLog"),
        description=description if isinstance(description, str) else None,
    )


def _parse_subscribed(entry: Any) -> SubscribedDomain | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("DomainName"), str):
        return None
    return SubscribedDomain(
        domain_name=entry["DomainName"].strip().lower(),
        pwn_count=_int_or_none(entry.get("PwnCount")),
        pwn_count_excluding_spam_lists=_int_or_none(entry.get("PwnCountExcludingSpamLists")),
        pwn_count_excluding_spam_lists_at_last_subscription_renewal=_int_or_none(
            entry.get("PwnCountExcludingSpamListsAtLastSubscriptionRenewal")
        ),
        next_subscription_renewal=_parse_datetime(entry.get("NextSubscriptionRenewal")),
    )


# --------------------------------------------------------------------------- client


class HibpClient:
    def __init__(
        self,
        http: httpx.AsyncClient,
        *,
        api_key: str | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        attempts: int = 4,
    ) -> None:
        self._http = http
        self._api_key = api_key
        self._sleep = sleep
        self._attempts = attempts

    @property
    def http(self) -> httpx.AsyncClient:
        return self._http

    async def _get(self, path: str, *, keyed: bool) -> FetchResult | None:
        """GET ``BASE_URL + path``; ``None`` on 404, typed errors otherwise."""
        headers = {"user-agent": get_settings().user_agent}
        if keyed:
            if not self._api_key:
                raise HibpInvalidKey("HIBP API key is missing")
            headers["hibp-api-key"] = self._api_key
        url = BASE_URL + path
        try:
            result = await request_with_retries(
                self._http, "GET", url, headers=headers, attempts=self._attempts, sleep=self._sleep
            )
        except httpx.TransportError as exc:
            raise HibpError(f"HIBP request failed ({type(exc).__name__}) for {redact_url(url)}") from None
        except ResponseTooLarge:
            raise HibpError(f"HIBP response too large for {redact_url(url)}") from None
        status = result.status_code
        if status == 404:
            return None
        if result.ok:
            return result
        message = f"HIBP returned HTTP {status} for {redact_url(url)}"
        if status == 401:
            raise HibpInvalidKey(message, status_code=status)
        if status == 403:
            raise HibpDomainNotVerified(message, status_code=status)
        if status == 429:
            raise HibpRateLimited(message, status_code=status)
        raise HibpError(message, status_code=status)

    @staticmethod
    def _json(result: FetchResult) -> Any:
        try:
            return result.json()
        except (ValueError, json.JSONDecodeError):
            raise HibpFormatError(f"HIBP returned a non-JSON body for {redact_url(result.url)}") from None

    async def breached_domain(self, domain: str) -> dict[str, list[str]]:
        result = await self._get(f"/breacheddomain/{quote(domain, safe='')}", keyed=True)
        if result is None:
            return {}
        payload = self._json(result)
        if not isinstance(payload, dict):
            raise HibpFormatError("HIBP domain search did not return an object")
        return {
            alias: [name for name in names if isinstance(name, str)]
            for alias, names in payload.items()
            if isinstance(alias, str) and isinstance(names, list)
        }

    async def subscribed_domains(self) -> list[SubscribedDomain]:
        result = await self._get("/subscribeddomains", keyed=True)
        payload = [] if result is None else self._json(result)
        if not isinstance(payload, list):
            raise HibpFormatError("HIBP subscribed domains did not return a list")
        return [d for d in (_parse_subscribed(e) for e in payload) if d is not None]

    async def breaches(self) -> list[BreachRecord]:
        result = await self._get("/breaches", keyed=False)
        payload = [] if result is None else self._json(result)
        if not isinstance(payload, list):
            raise HibpFormatError("HIBP breach catalogue did not return a list")
        return [b for b in (parse_breach(e) for e in payload) if b is not None]

    async def breach(self, name: str) -> BreachRecord | None:
        result = await self._get(f"/breach/{quote(name, safe='')}", keyed=False)
        return None if result is None else parse_breach(self._json(result))


@asynccontextmanager
async def open_client(api_key: str | None = None) -> AsyncIterator[HibpClient]:
    """HIBP client on the shared outbound HTTP defaults (egress proxy, timeouts, no redirects)."""
    async with outbound_client() as http:
        yield HibpClient(http, api_key=api_key)
