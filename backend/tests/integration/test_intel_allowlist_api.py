"""/api/v1/allowlist: list, canonicalizing create with retroactive apply, delete with re-evaluation."""

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from app.models import AllowlistEntry, AuditLog
from tests.helpers.intel_factories import make_allowlist_entry

URL = "/api/v1/allowlist"
NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)
ENTRY_FIELDS = {"id", "type", "value", "reason", "created_by", "expires_at", "created_at"}
REASON = "corporate infrastructure"


async def test_anonymous_is_rejected(client):
    assert (await client.get(URL)).status_code == 401


async def test_viewer_can_list_but_not_write(make_client, session):
    entry = await make_allowlist_entry(session, "domain", "benign.example", reason="vendor update server")
    await session.commit()
    viewer = await make_client("viewer")
    r = await viewer.get(URL)
    assert r.status_code == 200, r.text
    assert r.json() == [
        {
            "id": str(entry.id),
            "type": "domain",
            "value": "benign.example",
            "reason": "vendor update server",
            "created_by": None,
            "expires_at": None,
            "created_at": entry.created_at.isoformat().replace("+00:00", "Z"),
        }
    ]
    assert (await viewer.post(URL, json={"type": "domain", "value": "a.example", "reason": REASON})).status_code == 403


async def test_list_is_newest_first(make_client, session):
    older = await make_allowlist_entry(session, "domain", "older.example")
    older.created_at = NOW - dt.timedelta(days=2)
    newer = await make_allowlist_entry(session, "cidr", "45.61.49.0/24")
    await session.commit()
    reader = await make_client("service_reader")
    assert [e["id"] for e in (await reader.get(URL)).json()] == [str(newer.id), str(older.id)]


@pytest.mark.parametrize(
    ("entry_type", "raw", "expected"),
    [
        ("domain", "WWW.Example.COM.", "www.example.com"),
        ("domain_suffix", "corp[.]example", "corp.example"),
        ("cidr", "45.61.49.77/24", "45.61.49.0/24"),
        ("ipv4", "45[.]61[.]49[.]78", "45.61.49.78"),
        ("ipv6", "2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"),
        ("url", "hxxps://Updates.Example.com:443/feed?x=1#frag", "https://updates.example.com/feed?x=1"),
        ("url_prefix", "HTTPS://cdn.example.net/assets/", "https://cdn.example.net/assets/"),
        (
            "sha256",
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ],
)
async def test_create_canonicalizes_by_type(make_client, session, entry_type, raw, expected):
    analyst = await make_client("analyst")
    r = await analyst.post(URL, json={"type": entry_type, "value": raw, "reason": REASON})
    assert r.status_code == 201, r.text
    body = r.json()
    assert set(body) == ENTRY_FIELDS
    assert body["type"] == entry_type
    assert body["value"] == expected
    assert body["created_by"] == str(analyst.login.user_id)
    stored = await session.get(AllowlistEntry, uuid.UUID(body["id"]))
    assert stored is not None and stored.value == body["value"] and stored.reason == REASON


async def test_create_stores_the_expiry_and_audits(make_client, session):
    analyst = await make_client("analyst")
    expires = (NOW + dt.timedelta(days=7)).isoformat()
    r = await analyst.post(
        URL, json={"type": "domain", "value": "pentest.example", "reason": REASON, "expires_at": expires}
    )
    assert r.status_code == 201, r.text
    assert dt.datetime.fromisoformat(r.json()["expires_at"]) == NOW + dt.timedelta(days=7)
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "allowlist.create"))).scalars().one()
    assert audit.target_type == "allowlist_entry" and audit.target_id == r.json()["id"]
    assert audit.details == {
        "type": "domain",
        "value": "pentest.example",
        "expires_at": (NOW + dt.timedelta(days=7)).isoformat(),
        "allowlisted_iocs": 0,
    }
    assert REASON not in str(audit.details)  # free text may name people: not copied into the audit trail


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "email", "value": "someone@example.com", "reason": REASON},
        {"type": "ipv4", "value": "10.0.0.1", "reason": REASON},  # not a global address: never an IOC
        {"type": "domain", "value": "localhost", "reason": REASON},
        {"type": "sha256", "value": "abc123", "reason": REASON},
        {"type": "cidr", "value": "10.0.0.0/33", "reason": REASON},
        {"type": "cidr", "value": "0.0.0.0/0", "reason": REASON},  # would silence every IPv4 indicator
        {"type": "cidr", "value": "2000::/3", "reason": REASON},
        {"type": "url_prefix", "value": "javascript:alert(1)", "reason": REASON},
        {"type": "domain", "value": "ok.example", "reason": "x"},
        {"type": "domain", "value": "ok.example"},
        {"type": "domain", "value": "ok.example", "reason": REASON, "extra": 1},
        {"type": "domain", "value": "", "reason": REASON},
        {"type": "domain", "value": "ok.example", "reason": REASON, "expires_at": "2001-01-01T00:00:00Z"},
    ],
)
async def test_invalid_entries_are_rejected(make_client, payload):
    analyst = await make_client("analyst")
    r = await analyst.post(URL, json=payload)
    assert r.status_code == 422, r.text


async def test_duplicates_conflict_after_canonicalization(make_client):
    analyst = await make_client("analyst")
    assert (
        await analyst.post(URL, json={"type": "domain", "value": "dup.example", "reason": REASON})
    ).status_code == 201
    r = await analyst.post(URL, json={"type": "domain", "value": "DUP[.]example.", "reason": REASON})
    assert r.status_code == 409 and r.json()["error"]["code"] == "duplicate"
