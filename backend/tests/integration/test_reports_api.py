"""/api/v1/report-definitions and /api/v1/reports: CRUD, ad-hoc generation (202), listing, audited downloads."""

from __future__ import annotations

import datetime as dt
import hashlib
import uuid

import pytest
from sqlalchemy import select

from app.models import AuditLog, Report, ReportDefinition
from app.reports import schedule, service, storage
from app.reports import tasks as report_tasks
from tests.helpers.factories import make_report
from tests.helpers.outputs_factories import make_output_channel


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


@pytest.fixture
def reports_dir(tmp_path, settings_env):
    settings_env(report_storage_dir=str(tmp_path / "reports"))
    return tmp_path / "reports"


@pytest.fixture
def enqueued(monkeypatch):
    calls: list[uuid.UUID] = []
    monkeypatch.setattr(report_tasks, "enqueue_generate", lambda report_id: calls.append(report_id))
    return calls


async def actions(session, prefix: str) -> list[AuditLog]:
    stmt = select(AuditLog).where(AuditLog.action.startswith(prefix)).order_by(AuditLog.id)
    return list((await session.execute(stmt)).scalars())


def definition_body(**kw):
    body = {
        "name": "Weekly executive summary",
        "report_type": "executive_summary",
        "format": "pdf",
        "schedule_cron": "0 7 * * 1",
        "timezone": "Asia/Tashkent",
        "filters": {"attach": True},
    }
    body.update(kw)
    return body


# --------------------------------------------------------------------------- report definitions


async def test_definition_crud_computes_next_run_in_the_timezone(session, make_client):
    analyst = await make_client("analyst")
    channel = await make_output_channel(session, type="email", config={"recipients": ["ciso@example.com"]})
    await session.commit()

    before = utcnow()
    r = await analyst.post("/api/v1/report-definitions", json=definition_body(recipient_channel_ids=[str(channel.id)]))
    assert r.status_code == 201, r.text
    out = r.json()
    definition_id = out["id"]
    assert (out["report_type"], out["format"], out["timezone"], out["enabled"]) == (
        "executive_summary",
        "pdf",
        "Asia/Tashkent",
        True,
    )
    assert out["filters"] == {"attach": True} and out["recipient_channel_ids"] == [str(channel.id)]
    next_run = dt.datetime.fromisoformat(out["next_run_at"])
    assert next_run == schedule.next_run("0 7 * * 1", "Asia/Tashkent", before)
    assert (next_run.weekday(), next_run.hour, next_run.minute) == (0, 2, 0)  # Monday 07:00 +05 = 02:00 UTC
    assert out["last_run_at"] is None

    listing = await analyst.get("/api/v1/report-definitions")
    assert listing.status_code == 200 and [d["id"] for d in listing.json()] == [definition_id]

    r = await analyst.put(
        f"/api/v1/report-definitions/{definition_id}", json=definition_body(schedule_cron="0 6 * * *")
    )
    assert r.status_code == 200, r.text
    assert dt.datetime.fromisoformat(r.json()["next_run_at"]).hour == 1  # 06:00 +05
    assert r.json()["recipient_channel_ids"] == []

    r = await analyst.put(f"/api/v1/report-definitions/{definition_id}", json=definition_body(enabled=False))
    assert r.status_code == 200 and r.json()["next_run_at"] is None

    adhoc = await analyst.post("/api/v1/report-definitions", json=definition_body(name="Ad hoc", schedule_cron=None))
    assert adhoc.status_code == 201 and adhoc.json()["next_run_at"] is None

    assert (await analyst.delete(f"/api/v1/report-definitions/{definition_id}")).status_code == 204
    assert (await analyst.delete(f"/api/v1/report-definitions/{definition_id}")).status_code == 404
    audits = await actions(session, "report_definition.")
    assert [a.action for a in audits] == [
        "report_definition.create",
        "report_definition.update",
        "report_definition.update",
        "report_definition.create",
        "report_definition.delete",
    ]
    assert audits[0].details["schedule_cron"] == "0 7 * * 1"


@pytest.mark.parametrize(
    "override",
    [
        {"schedule_cron": "61 * * * *"},
        {"schedule_cron": "*/10 * * * *"},
        {"timezone": "Mars/Olympus"},
        {"report_type": "everything"},
        {"format": "xlsx"},
        {"filters": {"attach": True, "include_emails": True}},
        {"recipient_channel_ids": [str(uuid.UUID(int=5))]},
        {"name": ""},
        {"unexpected": 1},
    ],
)
async def test_definition_validation(session, make_client, override):
    admin = await make_client("admin")
    r = await admin.post("/api/v1/report-definitions", json=definition_body(**override))
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"
    assert (await session.execute(select(ReportDefinition))).scalars().all() == []


async def test_definition_name_conflict_and_permissions(session, make_client):
    admin = await make_client("admin")
    assert (await admin.post("/api/v1/report-definitions", json=definition_body())).status_code == 201
    assert (await admin.post("/api/v1/report-definitions", json=definition_body())).status_code == 409
    viewer = await make_client("viewer")
    assert (await viewer.get("/api/v1/report-definitions")).status_code == 200
    assert (await viewer.post("/api/v1/report-definitions", json=definition_body(name="x"))).status_code == 403
    assert (
        await viewer.post("/api/v1/reports/generate", json={"report_type": "ioc_digest", "format": "csv"})
    ).status_code == 403
    reader = await make_client("service_reader")
    assert (await reader.get("/api/v1/reports")).status_code == 403


# --------------------------------------------------------------------------- reports


async def test_generate_creates_a_pending_report_and_enqueues_it(session, make_client, enqueued):
    analyst = await make_client("analyst")
    r = await analyst.post("/api/v1/reports/generate", json={"report_type": "kev_exposure", "format": "csv"})
    assert r.status_code == 202, r.text
    report_id = uuid.UUID(r.json()["report_id"])
    assert enqueued == [report_id]
    report = await session.get(Report, report_id)
    assert (report.status, report.generated_by, report.definition_id) == ("pending", analyst.login.user_id, None)
    assert report.period_end - report.period_start == dt.timedelta(days=7)
    (audit,) = await actions(session, "report.generate")
    assert audit.target_id == str(report_id) and audit.details["report_type"] == "kev_exposure"

    start, end = "2026-11-01T00:00:00Z", "2026-11-08T00:00:00Z"
    r = await analyst.post(
        "/api/v1/reports/generate",
        json={"report_type": "alert_digest", "format": "pdf", "period_start": start, "period_end": end},
    )
    assert r.status_code == 202
    report = await session.get(Report, uuid.UUID(r.json()["report_id"]))
    assert report.period_start == dt.datetime(2026, 11, 1, tzinfo=dt.UTC)


@pytest.mark.parametrize(
    "body",
    [
        {"report_type": "alert_digest", "format": "pdf", "period_start": "2026-11-08T00:00:00Z",
         "period_end": "2026-11-01T00:00:00Z"},
        {"report_type": "alert_digest", "format": "pdf", "period_start": "2024-01-01T00:00:00Z",
         "period_end": "2026-01-01T00:00:00Z"},
        {"report_type": "alert_digest", "format": "docx"},
        {"report_type": "alert_digest", "format": "pdf", "definition_id": str(uuid.UUID(int=1))},
    ],
)  # fmt: skip
async def test_generate_validation(session, make_client, enqueued, body):
    analyst = await make_client("analyst")
    assert (await analyst.post("/api/v1/reports/generate", json=body)).status_code == 422
    assert enqueued == []


async def test_generate_survives_an_unreachable_broker(session, make_client, monkeypatch):
    def broken(report_id):
        raise ConnectionError("broker down")

    monkeypatch.setattr(report_tasks, "enqueue_generate", broken)
    analyst = await make_client("analyst")
    r = await analyst.post("/api/v1/reports/generate", json={"report_type": "ioc_digest", "format": "csv"})
    assert r.status_code == 202  # the scheduler picks up stale pending reports


async def test_list_is_a_page_newest_first(session, make_client):
    now = utcnow()
    ids = []
    for minutes in (30, 20, 10):
        report = await make_report(session, created_at=now - dt.timedelta(minutes=minutes), sha256="ab" * 32,
                                   size_bytes=10, period_start=now - dt.timedelta(days=7), period_end=now)  # fmt: skip
        ids.append(str(report.id))
    await session.commit()
    viewer = await make_client("viewer")

    first = await viewer.get("/api/v1/reports", params={"limit": 2})
    assert first.status_code == 200
    page = first.json()
    assert [r["id"] for r in page["items"]] == [ids[2], ids[1]] and page["next_cursor"]
    assert set(page["items"][0]) == {
        "id",
        "definition_id",
        "report_type",
        "format",
        "status",
        "size_bytes",
        "sha256",
        "period_start",
        "period_end",
        "created_at",
        "expires_at",
        "error",
    }
    second = await viewer.get("/api/v1/reports", params={"limit": 2, "cursor": page["next_cursor"]})
    assert [r["id"] for r in second.json()["items"]] == [ids[0]] and second.json()["next_cursor"] is None
    assert "storage_key" not in first.text


async def test_download_is_an_audited_attachment(session, make_client, reports_dir):
    report = await service.create_report(session, report_type="executive_summary", fmt="pdf")
    await session.commit()
    assert await service.generate_report(report.id) == "done"
    await session.refresh(report)
    viewer = await make_client("viewer")

    r = await viewer.get(f"/api/v1/reports/{report.id}/download")

    assert r.status_code == 200
    assert r.content.startswith(b"%PDF-") and hashlib.sha256(r.content).hexdigest() == report.sha256
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith("attachment;")
    assert f"sentinelcti-executive_summary-{report.period_end:%Y%m%d}.pdf" in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff"
    (audit,) = await actions(session, "report.download")
    assert (audit.target_id, audit.actor_id) == (str(report.id), str(viewer.login.user_id))


async def test_download_404s_for_pending_expired_missing_and_unknown_reports(session, make_client, reports_dir):
    viewer = await make_client("viewer")
    pending = await make_report(session, status="pending")
    expired = await make_report(session, format="csv", expires_at=utcnow() - dt.timedelta(minutes=1))
    stored = storage.write_report(expired.id, expired.created_at, "csv", b"a,b\n")
    expired.storage_key = stored.key
    missing = await make_report(session, format="csv", storage_key=f"2026/11/{uuid.uuid4()}.csv")
    escape = await make_report(session, format="csv", storage_key="../../etc/passwd")
    await session.commit()
    for report_id in (pending.id, expired.id, missing.id, escape.id, uuid.uuid4()):
        r = await viewer.get(f"/api/v1/reports/{report_id}/download")
        assert r.status_code == 404, report_id
        assert r.json()["error"]["code"] == "not_found"
    assert await actions(session, "report.download") == []
