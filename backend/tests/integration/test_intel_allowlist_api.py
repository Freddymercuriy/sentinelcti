"""/api/v1/allowlist: list, canonicalizing create with retroactive apply, delete with re-evaluation."""

import datetime as dt
import uuid

import pytest
from sqlalchemy import func, select, update

from app.intel.sink import SINK_LOCK_KEY, indicator_sink
from app.models import AllowlistEntry, AuditLog, EventOutbox, Ioc
from tests.helpers.intel_factories import make_allowlist_entry, make_intel_ioc, make_sink_context, obs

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


# --------------------------------------------------------------------------- retroactive apply

HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.fixture
async def iocs(session):
    """Active IOCs covering every entry type, near misses, and non-active IOCs that must stay untouched."""
    specs = {
        "ip": ("ipv4", "45.61.49.78", {}),
        "ip_other": ("ipv4", "45.61.50.1", {}),
        "ip6": ("ipv6", "2606:4700:4700::1111", {}),
        "corp": ("domain", "corp.example", {}),
        "vpn": ("domain", "vpn.corp.example", {}),
        "lookalike": ("domain", "evilcorp.example", {}),
        "embedded": ("domain", "corp.example.evil.example", {}),
        "corp_url": ("url", "https://cdn.corp.example/app.js", {}),
        "ip_url": ("url", "http://45.61.49.78/payload.bin", {}),
        "feed": ("url", "https://updates.example.com/feed/v2.xml", {}),
        "feed_other": ("url", "https://updates.example.com/other", {}),
        "hash": ("sha256", HASH, {}),
        "fp": ("domain", "fp.corp.example", {"status": "false_positive"}),
        "expired": ("domain", "old.corp.example", {"status": "expired", "last_seen": NOW - dt.timedelta(days=90)}),
    }
    out = {key: await make_intel_ioc(session, t, v, **kw) for key, (t, v, kw) in specs.items()}
    await session.commit()
    return out


async def statuses(session, iocs):
    by_id = {row.id: row.status for row in await session.execute(select(Ioc.id, Ioc.status))}
    return {key: by_id[ioc.id] for key, ioc in iocs.items()}


async def updated_events(session, after_id=0):
    rows = await session.execute(
        select(EventOutbox).where(EventOutbox.event_type == "ioc.updated", EventOutbox.id > after_id)
    )
    return {e.entity_id: e.payload for e in rows.scalars()}


async def last_event_id(session):
    return await session.scalar(select(func.coalesce(func.max(EventOutbox.id), 0)))


@pytest.mark.parametrize(
    ("entry_type", "value", "expected"),
    [
        ("ipv4", "45.61.49.78", {"ip"}),
        ("cidr", "45.61.49.0/24", {"ip"}),  # CIDR entries cover IP indicators (URL hosts: domain_suffix only)
        ("ipv6", "2606:4700:4700::1111", {"ip6"}),
        ("cidr", "2606:4700::/32", {"ip6"}),
        ("domain", "corp.example", {"corp"}),
        ("domain_suffix", "corp.example", {"corp", "vpn", "corp_url"}),
        ("url", "https://updates.example.com/feed/v2.xml", {"feed"}),
        ("url_prefix", "https://updates.example.com/feed", {"feed"}),
        ("sha256", HASH.upper(), {"hash"}),
    ],
)
async def test_create_allowlists_matching_active_iocs(make_client, session, iocs, entry_type, value, expected):
    analyst = await make_client("analyst")
    r = await analyst.post(URL, json={"type": entry_type, "value": value, "reason": REASON})
    assert r.status_code == 201, r.text

    current = await statuses(session, iocs)
    assert {key for key, status in current.items() if status == "allowlisted"} == expected
    assert current["fp"] == "false_positive" and current["expired"] == "expired"
    assert await updated_events(session) == {str(iocs[k].id): {"ioc_id": str(iocs[k].id)} for k in expected}
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "allowlist.create"))).scalars().one()
    assert audit.details["allowlisted_iocs"] == len(expected)


async def test_entries_created_through_the_api_filter_ingest(make_client, session):
    analyst = await make_client("analyst")
    r = await analyst.post(URL, json={"type": "domain_suffix", "value": "CORP.example", "reason": REASON})
    assert r.status_code == 201, r.text
    ctx = await make_sink_context(session, "urlhaus")
    counts = await indicator_sink(ctx, [obs("url", "hxxps://cdn.corp[.]example/x.js"), obs("domain", "evil.example")])
    assert (counts.allowlisted, counts.created) == (1, 1)


# --------------------------------------------------------------------------- delete and re-evaluation


async def create(client, entry_type, value):
    r = await client.post(URL, json={"type": entry_type, "value": value, "reason": REASON})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def test_delete_restores_iocs_that_no_other_entry_matches(make_client, session, iocs):
    analyst = await make_client("analyst")
    suffix = await create(analyst, "domain_suffix", "corp.example")  # corp, vpn, corp_url
    exact = await create(analyst, "domain", "vpn.corp.example")  # vpn is covered twice
    await session.execute(
        update(Ioc).where(Ioc.id == iocs["corp_url"].id).values(expires_at=NOW - dt.timedelta(days=1))
    )
    await session.commit()
    before = await last_event_id(session)

    r = await analyst.delete(f"{URL}/{suffix}")
    assert r.status_code == 204, r.text
    current = await statuses(session, iocs)
    assert current["corp"] == "active"
    assert current["corp_url"] == "expired"  # past its TTL while allowlisted
    assert current["vpn"] == "allowlisted"  # the exact entry still matches
    assert current["fp"] == "false_positive"
    assert set(await updated_events(session, before)) == {str(iocs["corp"].id), str(iocs["corp_url"].id)}
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "allowlist.delete"))).scalars().one()
    assert audit.target_type == "allowlist_entry" and audit.target_id == suffix
    assert audit.details == {"type": "domain_suffix", "value": "corp.example", "restored_iocs": 2}
    assert await session.scalar(select(func.count()).where(AllowlistEntry.id == uuid.UUID(suffix))) == 0

    assert (await analyst.delete(f"{URL}/{exact}")).status_code == 204
    assert (await statuses(session, iocs))["vpn"] == "active"


async def test_expired_entries_do_not_keep_iocs_allowlisted(make_client, session, iocs):
    analyst = await make_client("analyst")
    suffix = await create(analyst, "domain_suffix", "corp.example")
    await make_allowlist_entry(session, "domain", "vpn.corp.example", expires_at=NOW - dt.timedelta(hours=1))
    await session.commit()
    assert (await analyst.delete(f"{URL}/{suffix}")).status_code == 204
    assert (await statuses(session, iocs))["vpn"] == "active"


async def test_delete_unknown_or_malformed_id(make_client):
    analyst = await make_client("analyst")
    r = await analyst.delete(f"{URL}/{uuid.uuid4()}")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert (await analyst.delete(f"{URL}/not-a-uuid")).status_code == 422


async def test_viewer_cannot_delete(make_client, session):
    entry = await make_allowlist_entry(session, "domain", "benign.example")
    await session.commit()
    viewer = await make_client("viewer")
    assert (await viewer.delete(f"{URL}/{entry.id}")).status_code == 403


# --------------------------------------------------------------------------- contention with feed imports


async def test_writes_fail_fast_while_a_feed_import_holds_the_ingest_lock(
    make_client, session, sessionmaker, monkeypatch
):
    from app.api.v1 import allowlist as allowlist_api

    monkeypatch.setattr(allowlist_api, "LOCK_TIMEOUT_MS", 200)
    entry = await make_allowlist_entry(session, "domain", "benign.example")
    await session.commit()
    analyst = await make_client("analyst")
    async with sessionmaker() as importer:
        await importer.execute(select(func.pg_advisory_xact_lock(SINK_LOCK_KEY)))  # a running sink batch
        post = await analyst.post(URL, json={"type": "domain", "value": "new.example", "reason": REASON})
        delete = await analyst.delete(f"{URL}/{entry.id}")
        await importer.rollback()
    for r in (post, delete):
        assert r.status_code == 503, r.text
        assert r.json()["error"]["code"] == "busy" and r.headers["retry-after"]
    assert (
        await analyst.post(URL, json={"type": "domain", "value": "new.example", "reason": REASON})
    ).status_code == 201
