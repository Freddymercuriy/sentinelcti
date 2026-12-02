"""/api/v1/iocs: list + filters + keyset pagination, stats, detail, tags, status, export."""

import csv
import datetime as dt
import io
import json
import uuid

import pytest
import stix2
from sqlalchemy import select

from app.models import AuditLog, EventOutbox, Ioc
from tests.helpers.intel_factories import make_allowlist_entry, make_feed_source, make_intel_ioc

NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)
SUMMARY_FIELDS = {
    "id",
    "type",
    "value",
    "status",
    "confidence",
    "tlp",
    "first_seen",
    "last_seen",
    "expires_at",
    "sources",
    "source_count",
    "tags",
    "threat_types",
    "malware_families",
    "attack_techniques",
}
DETAIL_EXTRA = {"base_confidence", "ttl_seconds", "attributes", "stix", "sightings"}


@pytest.fixture
async def corpus(session):
    urlhaus = await make_feed_source(session, "urlhaus", reliability="B")
    threatfox = await make_feed_source(session, "threatfox", reliability="C")
    otx = await make_feed_source(session, "otx", reliability="C")
    iocs = {
        "url": await make_intel_ioc(
            session,
            "url",
            "http://evil.example/payload.exe",
            confidence=90,
            last_seen=NOW - dt.timedelta(hours=1),
            sources=(urlhaus, threatfox),
            tags=["exe", "mirai"],
            threat_types=["malware_download"],
            malware_families=["Mirai"],
            attack_techniques=["T1105"],
        ),
        "domain": await make_intel_ioc(
            session,
            "domain",
            "c2.evil.example",
            confidence=60,
            last_seen=NOW - dt.timedelta(hours=2),
            sources=(threatfox,),
            tags=["c2"],
            threat_types=["botnet_cc"],
            malware_families=["Cobalt Strike"],
            attack_techniques=["T1071"],
            tlp="amber",
        ),
        "ip": await make_intel_ioc(
            session, "ipv4", "45.61.49.78", confidence=30, last_seen=NOW - dt.timedelta(days=3), sources=(otx,)
        ),
        "fp": await make_intel_ioc(
            session,
            "domain",
            "benign.example",
            status="false_positive",
            confidence=20,
            last_seen=NOW - dt.timedelta(days=5),
            sources=(otx,),
        ),
        "hash": await make_intel_ioc(
            session,
            "sha256",
            "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e",
            confidence=75,
            last_seen=NOW - dt.timedelta(days=10),
            sources=(urlhaus,),
            created_at=NOW - dt.timedelta(days=10),
        ),
    }
    await session.commit()
    return iocs


async def values(client, **params):
    r = await client.get("/api/v1/iocs", params=params)
    assert r.status_code == 200, r.text
    return [item["value"] for item in r.json()["items"]]


async def test_anonymous_is_rejected(client):
    assert (await client.get("/api/v1/iocs")).status_code == 401


async def test_list_returns_summaries_sorted_by_last_seen(make_client, corpus):
    viewer = await make_client("viewer")
    r = await viewer.get("/api/v1/iocs")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["next_cursor"] is None
    assert [i["value"] for i in body["items"]] == [
        "http://evil.example/payload.exe",
        "c2.evil.example",
        "45.61.49.78",
        "benign.example",
        "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e",
    ]
    first = body["items"][0]
    assert set(first) == SUMMARY_FIELDS
    assert first["sources"] == ["threatfox", "urlhaus"] and first["source_count"] == 2
    assert first["id"] == str(corpus["url"].id)


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"q": "EVIL"}, ["http://evil.example/payload.exe", "c2.evil.example"]),
        ({"q": "100%_"}, []),
        ({"type": "domain"}, ["c2.evil.example", "benign.example"]),
        ({"status": "false_positive"}, ["benign.example"]),
        (
            {"min_confidence": 70},
            ["http://evil.example/payload.exe", "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"],
        ),
        ({"tag": "mirai"}, ["http://evil.example/payload.exe"]),
        ({"technique": "T1071"}, ["c2.evil.example"]),
        ({"malware": "cobalt strike"}, ["c2.evil.example"]),
        ({"source": "otx"}, ["45.61.49.78", "benign.example"]),
        ({"source": "threatfox", "type": "url"}, ["http://evil.example/payload.exe"]),
        (
            {"seen_after": (NOW - dt.timedelta(days=4)).isoformat()},
            ["http://evil.example/payload.exe", "c2.evil.example", "45.61.49.78"],
        ),
        (
            {"seen_before": (NOW - dt.timedelta(days=4)).isoformat()},
            ["benign.example", "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"],
        ),
    ],
)
async def test_list_filters(make_client, corpus, params, expected):
    viewer = await make_client("viewer")
    assert await values(viewer, **params) == expected


@pytest.mark.parametrize(
    "params",
    [
        {"type": "email"},
        {"status": "new"},
        {"min_confidence": 101},
        {"technique": "TA0001"},
        {"source": "Bogus-Key"},  # any feed_sources.key pattern is a valid filter; this one is malformed
        {"limit": 0},
        {"cursor": "!!!"},
    ],
)
async def test_invalid_filters_are_rejected(make_client, corpus, params):
    viewer = await make_client("viewer")
    assert (await viewer.get("/api/v1/iocs", params=params)).status_code == 422


async def test_keyset_pagination(make_client, corpus):
    viewer = await make_client("viewer")
    seen = []
    cursor = None
    for _ in range(3):
        params = {"limit": 2, **({"cursor": cursor} if cursor else {})}
        body = (await viewer.get("/api/v1/iocs", params=params)).json()
        seen += [i["value"] for i in body["items"]]
        cursor = body["next_cursor"]
        if not cursor:
            break
    assert seen == await values(viewer)
    assert cursor is None


async def test_stats(make_client, corpus):
    viewer = await make_client("viewer")
    r = await viewer.get("/api/v1/iocs/stats")
    assert r.status_code == 200, r.text
    assert r.json() == {
        "active": 4,
        "new_24h": 4,
        "by_type": {"url": 1, "domain": 1, "ipv4": 1, "sha256": 1},
        "by_source": {"urlhaus": 2, "threatfox": 2, "otx": 1},
    }


async def test_detail_includes_sightings(make_client, corpus):
    viewer = await make_client("viewer")
    r = await viewer.get(f"/api/v1/iocs/{corpus['url'].id}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == SUMMARY_FIELDS | DETAIL_EXTRA
    assert body["base_confidence"] == 90 and body["ttl_seconds"] == 30 * 86400
    sightings = {s["source"]: s for s in body["sightings"]}
    assert set(sightings) == {"urlhaus", "threatfox"}
    assert sightings["urlhaus"]["source_name"] == "abuse.ch URLhaus"
    assert set(sightings["urlhaus"]) == {
        "source",
        "source_name",
        "source_ref",
        "first_seen",
        "last_seen",
        "times_seen",
        "source_confidence",
        "context",
    }
    assert (await viewer.get(f"/api/v1/iocs/{uuid.uuid4()}")).status_code == 404
    assert (await viewer.get("/api/v1/iocs/not-a-uuid")).status_code == 422


async def test_tags_are_validated_audited_and_reindexed(make_client, session, corpus):
    analyst = await make_client("analyst")
    ioc = corpus["url"]
    r = await analyst.post(f"/api/v1/iocs/{ioc.id}/tags", json={"add": ["Campaign:Q4", "triaged"], "remove": ["exe"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["tags"] == ["mirai", "campaign:q4", "triaged"]
    assert set(body) == SUMMARY_FIELDS | DETAIL_EXTRA
    indicator = body["stix"]["objects"][0]
    assert indicator["labels"] == ["mirai", "campaign:q4", "triaged"]
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "ioc.tags"))).scalars().one()
    assert audit.target_id == str(ioc.id) and audit.details == {"added": ["campaign:q4", "triaged"], "removed": ["exe"]}
    event = (await session.execute(select(EventOutbox).where(EventOutbox.event_type == "ioc.updated"))).scalars().one()
    assert event.payload == {"ioc_id": str(ioc.id)}


@pytest.mark.parametrize(
    "body",
    [
        {"add": ["bad tag!"]},
        {"add": ["x" * 65]},
        {"add": [""]},
        {"add": ["ok"], "extra": 1},
        {"add": [f"t{i}" for i in range(51)]},
    ],
)
async def test_invalid_tag_requests(make_client, corpus, body):
    analyst = await make_client("analyst")
    assert (await analyst.post(f"/api/v1/iocs/{corpus['url'].id}/tags", json=body)).status_code == 422


async def test_tag_limit_applies_to_the_resulting_set(make_client, corpus):
    analyst = await make_client("analyst")
    url = f"/api/v1/iocs/{corpus['url'].id}/tags"
    assert (await analyst.post(url, json={"add": [f"a{i}" for i in range(48)]})).status_code == 200
    r = await analyst.post(url, json={"add": ["one-too-many"]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "too_many_tags"


async def test_viewer_cannot_write(make_client, corpus):
    viewer = await make_client("viewer")
    ioc_id = corpus["url"].id
    assert (await viewer.post(f"/api/v1/iocs/{ioc_id}/tags", json={"add": ["x"]})).status_code == 403
    assert (await viewer.patch(f"/api/v1/iocs/{ioc_id}", json={"status": "false_positive"})).status_code == 403


async def test_status_changes(make_client, session, corpus):
    analyst = await make_client("analyst")
    url = f"/api/v1/iocs/{corpus['domain'].id}"
    r = await analyst.patch(url, json={"status": "false_positive"})
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    r = await analyst.patch(url, json={"status": "active"})
    assert r.status_code == 200 and r.json()["status"] == "active"
    audits = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "ioc.status").order_by(AuditLog.id)))
        .scalars()
        .all()
    )
    assert [a.details for a in audits] == [
        {"from": "active", "to": "false_positive"},
        {"from": "false_positive", "to": "active"},
    ]
    events = (await session.execute(select(EventOutbox).where(EventOutbox.event_type == "ioc.updated"))).scalars().all()
    assert len(events) == 2
    assert (await analyst.patch(url, json={"status": "expired"})).status_code == 422
    assert (await analyst.patch(url, json={"status": "active", "x": 1})).status_code == 422


async def test_reactivating_an_allowlisted_or_expired_ioc_conflicts(make_client, session):
    source = await make_feed_source(session, "otx")
    allowed = await make_intel_ioc(session, "domain", "cdn.vendor.example", status="allowlisted", sources=(source,))
    await make_allowlist_entry(session, "domain", "cdn.vendor.example")
    old = NOW - dt.timedelta(days=90)
    expired = await make_intel_ioc(
        session, "domain", "old.evil.example", status="expired", last_seen=old, expires_at=old
    )
    stale_fp = await make_intel_ioc(
        session, "domain", "stale-fp.evil.example", status="false_positive", last_seen=old, expires_at=old
    )
    await session.commit()
    analyst = await make_client("analyst")
    r = await analyst.patch(f"/api/v1/iocs/{allowed.id}", json={"status": "active"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "allowlisted"
    r = await analyst.patch(f"/api/v1/iocs/{expired.id}", json={"status": "active"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "expired"
    r = await analyst.patch(f"/api/v1/iocs/{stale_fp.id}", json={"status": "active"})
    assert r.status_code == 200 and r.json()["status"] == "expired"  # restored, but already past its TTL


# --------------------------------------------------------------------------- export


async def test_csv_export_is_attachment_formula_safe_and_audited(make_client, session, corpus):
    nasty = await make_intel_ioc(
        session,
        "domain",
        "formula.evil.example",
        tags=["-dash"],
        malware_families=['=HYPERLINK("http://x")', "+cmd", "@SUM(1)", "\tTab", "\rCR", "Safe"],
    )
    await session.commit()
    analyst = await make_client("analyst")
    r = await analyst.get("/api/v1/iocs/export", params={"format": "csv", "type": "domain", "status": "active"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith("attachment; filename=")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert [row["value"] for row in rows] == ["formula.evil.example", "c2.evil.example"]
    row = rows[0]
    assert row["id"] == str(nasty.id)
    assert row["tags"] == "'-dash"
    families = row["malware_families"].split(";")
    assert families[0] == '\'=HYPERLINK("http://x")'
    assert families[1:5] == ["'+cmd", "'@SUM(1)", "'\tTab", "'\rCR"] and families[5] == "Safe"
    assert rows[1]["sources"] == "threatfox"
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "ioc.export"))).scalars().one()
    assert audit.details == {
        "format": "csv",
        "filters": {"type": "domain", "status": "active"},
        "rows": 2,
        "truncated": False,
    }


async def test_stix_export_is_a_valid_bundle(make_client, corpus):
    reader = await make_client("service_reader")
    r = await reader.get("/api/v1/iocs/export", params={"format": "stix", "status": "active"})
    assert r.status_code == 200, r.text
    assert "attachment" in r.headers["content-disposition"]
    bundle = r.json()
    parsed = stix2.parse(bundle, allow_custom=False)
    assert parsed.type == "bundle"
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert {o["id"] for o in indicators} == {f"indicator--{corpus[k].id}" for k in ("url", "domain", "ip", "hash")}
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids))
    for obj in bundle["objects"]:
        stix2.parse(obj, allow_custom=False)


async def test_export_requires_permission_and_format(make_client, corpus):
    viewer = await make_client("viewer")
    assert (await viewer.get("/api/v1/iocs/export", params={"format": "csv"})).status_code == 403
    analyst = await make_client("analyst")
    assert (await analyst.get("/api/v1/iocs/export", params={"format": "xml"})).status_code == 422
    assert (await analyst.get("/api/v1/iocs/export")).status_code == 422


async def test_export_is_capped(make_client, session, corpus, monkeypatch):
    from app.api.v1 import iocs as iocs_api

    monkeypatch.setattr(iocs_api, "EXPORT_MAX_ROWS", 2)
    analyst = await make_client("analyst")
    r = await analyst.get("/api/v1/iocs/export", params={"format": "csv"})
    assert r.status_code == 200
    assert len(list(csv.DictReader(io.StringIO(r.text)))) == 2
    assert r.headers["x-export-truncated"] == "true"
    audit = (await session.execute(select(AuditLog).where(AuditLog.action == "ioc.export"))).scalars().one()
    assert audit.details["rows"] == 2 and audit.details["truncated"] is True


async def test_export_uses_current_row_values(make_client, session, corpus):
    # Rows without a stored STIX document (e.g. inserted by other tools) are rendered on the fly.
    ioc = await session.get(Ioc, corpus["ip"].id)
    assert ioc.stix == {}
    analyst = await make_client("analyst")
    r = await analyst.get("/api/v1/iocs/export", params={"format": "stix", "q": "45.61.49.78"})
    indicator = next(o for o in r.json()["objects"] if o["type"] == "indicator")
    assert indicator["pattern"] == "[ipv4-addr:value = '45.61.49.78']"
    assert json.dumps(indicator)
