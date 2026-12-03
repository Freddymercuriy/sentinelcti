"""``/regional/sources``: the connection state of each source and deleting a source."""

import datetime as dt

import pytest
from sqlalchemy import func, select

from app.core import ssrf
from app.models import AuditLog, FeedRun, FeedSource, RegionalItem, RegionalSourceCandidate, utcnow
from tests.helpers.regional_factories import make_item, make_processing_record, make_regional_source

RSS = {
    "key": "example_cert_rss",
    "name": "Example CERT",
    "connector": "rss",
    "config": {"url": "https://cert.example/feed/"},
    "reliability": "A",
    "source_type": "cert",
    "legal_ref": "LIA-REG-2026-01",
    "country_focus": ["UZ"],
}


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    async def resolve(host):
        return ["93.184.216.34"]

    monkeypatch.setattr(ssrf, "system_resolve", resolve)


async def _run(session, source, status, *, error=None, age=dt.timedelta(minutes=1)):
    record = await make_processing_record(session, check_type="regional_watch", subject_ref=source.key)
    run = FeedRun(
        source_id=source.id,
        processing_record_id=record.id,
        status=status,
        error=error,
        started_at=utcnow() - age,
        finished_at=None if status == "running" else utcnow(),
    )
    session.add(run)
    await session.commit()
    return run


async def _connection(client, key):
    [row] = [s for s in (await client.get("/api/v1/regional/sources")).json() if s["key"] == key]
    return row["connection"], row["connection_error"]


async def test_connection_follows_the_latest_run(make_client, session):
    admin = await make_client("admin")
    source = await make_regional_source(session, "example_rss", enabled=True)
    await session.commit()
    assert await _connection(admin, "example_rss") == ("unknown", None)

    await _run(session, source, "failed", error="ConnectError: timed out", age=dt.timedelta(minutes=5))
    assert await _connection(admin, "example_rss") == ("offline", "ConnectError: timed out")

    await _run(session, source, "running")
    assert await _connection(admin, "example_rss") == ("checking", None)

    await _run(session, source, "success", age=dt.timedelta(seconds=10))
    assert await _connection(admin, "example_rss") == ("online", None)

    source.enabled = False
    await session.commit()
    assert await _connection(admin, "example_rss") == ("paused", None)


async def test_a_run_left_running_by_a_dead_worker_reads_as_offline(make_client, session):
    admin = await make_client("admin")
    source = await make_regional_source(session, "example_rss", enabled=True)
    await _run(session, source, "running", age=dt.timedelta(hours=2))
    state, error = await _connection(admin, "example_rss")
    assert state == "offline" and "did not finish" in error


async def test_admin_deletes_a_source_with_its_items_and_the_audit_keeps_it(make_client, session):
    admin = await make_client("admin")
    assert (await admin.post("/api/v1/regional/sources", json=RSS)).status_code == 201
    source = await session.scalar(select(FeedSource).where(FeedSource.key == "example_cert_rss"))
    await _run(session, source, "success")
    await make_item(session, source)
    await session.commit()

    resp = await admin.delete("/api/v1/regional/sources/example_cert_rss")
    assert resp.status_code == 204, resp.text
    session.expire_all()
    assert await session.scalar(select(FeedSource).where(FeedSource.key == "example_cert_rss")) is None
    assert await session.scalar(select(func.count()).select_from(RegionalItem)) == 0
    assert await session.scalar(select(func.count()).select_from(FeedRun)) == 0
    [entry] = (await session.execute(select(AuditLog).where(AuditLog.action == "regional.source.delete"))).scalars()
    assert entry.target_id == "example_cert_rss"
    assert entry.details["items_deleted"] == 1 and entry.details["legal_ref"] == "LIA-REG-2026-01"
    assert [s["key"] for s in (await admin.get("/api/v1/regional/sources")).json()] == []

    # the key is free again
    assert (await admin.post("/api/v1/regional/sources", json=RSS)).status_code == 201


async def test_deleting_an_approved_candidates_source_keeps_the_candidate(make_client, session):
    admin = await make_client("admin")
    candidate = await session.scalar(
        select(RegionalSourceCandidate).where(RegionalSourceCandidate.status == "proposed")
    )
    if candidate is None:
        pytest.skip("no seeded candidate")
    candidate_id = candidate.id
    resp = await admin.post(f"/api/v1/regional/candidates/{candidate_id}/approve", json={"legal_ref": "LIA-REG-1"})
    assert resp.status_code == 200, resp.text
    key = resp.json()["source_key"]
    assert (await admin.delete(f"/api/v1/regional/sources/{key}")).status_code == 204
    session.expire_all()
    kept = await session.get(RegionalSourceCandidate, candidate_id, populate_existing=True)
    assert (kept.status, kept.source_id, kept.decided_at) == ("proposed", None, None)


async def test_only_configurers_delete_and_built_in_feeds_are_not_regional(make_client, session):
    await make_regional_source(session, "example_rss")
    await session.commit()
    analyst = await make_client("analyst")
    assert (await analyst.delete("/api/v1/regional/sources/example_rss")).status_code == 403
    admin = await make_client("admin")
    assert (await admin.delete("/api/v1/regional/sources/nvd")).status_code == 404
    assert (await admin.delete("/api/v1/regional/sources/missing_key")).status_code == 404
    assert await session.scalar(select(FeedSource).where(FeedSource.key == "example_rss")) is not None
