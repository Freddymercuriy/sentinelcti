"""Report generators (aggregates over [period_start, period_end)) and the generation service: storage, SHA-256,
expiry, processing records, schedules and delivery to recipient channels."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from decimal import Decimal

import httpx
import pytest
import respx
from sqlalchemy import select

from app.core import audit, mailer
from app.models import Breach, ProcessingRecord, Report, ReportDefinition, RetentionPolicy, User, Vulnerability
from app.models import VulnerabilityMatch as Match
from app.reports import generators, render, schedule, service, storage, tasks
from tests.helpers.factories import make_alert, make_asset, make_breach, make_exposure, make_ioc
from tests.helpers.outputs_factories import HMAC_KEY, fake_dns, make_output_channel
from tests.unit.test_reports_render import pdf_text

HOOK_URL = "https://soar.example.com/hooks/sentinel"


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


@pytest.fixture
def reports_dir(tmp_path, settings_env):
    settings_env(report_storage_dir=str(tmp_path / "reports"))
    return tmp_path / "reports"


async def make_user(session) -> User:
    user = User(issuer="https://idp.test/realms/sentinel", subject=str(uuid.uuid4()), email="analyst@example.com",
                display_name="Analyst", roles=["analyst"])  # fmt: skip
    session.add(user)
    await session.flush()
    return user


def window(now: dt.datetime) -> dict[str, dt.datetime]:
    return {"period_start": now - dt.timedelta(days=7), "period_end": now + dt.timedelta(minutes=1)}


def kpis(data) -> dict:
    return dict(data.kpis)


def table(data, title: str) -> list[list]:
    (match,) = [t for t in data.tables if t.title == title]
    return match.rows


# --------------------------------------------------------------------------- generators


async def seed_security_posture(session, now):
    a1 = await make_asset(session, value="vpn.example.com", criticality=5)
    a2 = await make_asset(session, value="mail.example.com")
    await make_alert(session, severity="critical", risk_score=100, title="CVE-2024-3400 affects vpn.example.com",
                     created_at=now - dt.timedelta(days=1))  # fmt: skip
    await make_alert(session, severity="high", status="resolved", created_at=now - dt.timedelta(hours=6),
                     resolved_at=now - dt.timedelta(hours=2))  # fmt: skip
    acked = await make_alert(session, severity="low", status="acknowledged", created_at=now - dt.timedelta(hours=2))
    await audit.record(session, action="alert.transition", actor_type="user", target_type="alert",
                       target_id=str(acked.id), details={"from": "new", "to": "acknowledged"})  # fmt: skip
    await make_alert(session, severity="medium", created_at=now - dt.timedelta(days=30))  # open, outside the period
    await make_alert(session, severity="info", created_at=now + dt.timedelta(minutes=1))  # at period_end: excluded
    session.add_all(
        [
            Vulnerability(cve_id="CVE-2024-3400", kev=True, kev_date_added=(now - dt.timedelta(days=3)).date(),
                          cvss_score=Decimal("10.0"), kev_vendor="Palo Alto Networks", kev_product="PAN-OS",
                          kev_due_date=(now - dt.timedelta(days=1)).date(), kev_ransomware="Unknown",
                          kev_name="Palo Alto Networks PAN-OS Command Injection Vulnerability"),
            Vulnerability(cve_id="CVE-2023-4966", kev=True, kev_date_added=dt.date(2023, 10, 18),
                          cvss_score=Decimal("9.4"), kev_vendor="Citrix", kev_product="NetScaler ADC",
                          kev_due_date=dt.date(2023, 11, 8), kev_ransomware="Known", kev_name="Citrix Bleed"),
            Vulnerability(cve_id="CVE-2024-0001", kev=False, cvss_score=Decimal("5.0")),
        ]
    )  # fmt: skip
    await session.flush()
    session.add_all(
        [
            Match(cve_id="CVE-2024-3400", asset_id=a1.id, match_type="cpe", status="open"),
            Match(cve_id="CVE-2023-4966", asset_id=a2.id, match_type="cpe", status="open"),
            Match(cve_id="CVE-2023-4966", asset_id=a1.id, match_type="cpe", status="mitigated"),
            Match(cve_id="CVE-2024-0001", asset_id=a2.id, match_type="vendor_product", status="open"),
        ]
    )
    await make_ioc(session, type="domain", value="c2-one.bad.example")
    await make_ioc(session, type="domain", value="c2-two.bad.example", tlp="red")
    await make_ioc(session, type="ipv4", value="203.0.113.45", confidence=90, threat_types=["botnet_cc"])
    await make_ioc(session, type="ipv4", value="198.51.100.7", created_at=now - dt.timedelta(days=10))
    adobe = await make_breach(session, name="Adobe", title="Adobe", is_verified=True)
    hidden = await make_breach(session, name="SensitiveForum", title="Sensitive Forum", is_sensitive=True)
    await make_exposure(session, asset=a2, breach=adobe, email="jane.roe@mail.example.com")
    await make_exposure(session, asset=a2, breach=adobe, email="john.doe@mail.example.com", status="closed")
    await make_exposure(session, asset=a2, breach=hidden, email="sam.poe@mail.example.com", status="triaged")
    await session.commit()


async def test_executive_summary(session):
    now = utcnow()
    await seed_security_posture(session, now)
    data = await generators.build(session, "executive_summary", **window(now))

    k = kpis(data)
    assert k["Alerts created"] == 3 and k["Open alerts (now)"] == 3
    assert k["MTTA (hours)"] == pytest.approx(2.0, abs=0.1)
    assert k["MTTR (hours)"] == pytest.approx(4.0, abs=0.01)
    assert (k["New KEV entries"], k["Open vulnerability matches"]) == (1, 3)
    assert (k["IOCs ingested"], k["Open exposures"]) == (3, 2)
    by_severity = {r[0]: r[1:] for r in table(data, "Alerts by severity")}
    assert by_severity["critical"] == [1, 1] and by_severity["high"] == [1, 0] and by_severity["medium"] == [0, 1]
    assert dict(table(data, "IOC ingest by type")) == {"domain": 2, "ipv4": 1}
    assert dict(table(data, "Open exposures by severity")) == {"high": 2}
    assert table(data, "Top alerts by risk")[0][3] == "CVE-2024-3400 affects vpn.example.com"


async def test_alert_digest_respects_the_half_open_period(session):
    now = utcnow()
    await seed_security_posture(session, now)
    data = await generators.build(session, "alert_digest", **window(now))
    rows = table(data, "Alerts")
    assert len(rows) == 3 and {r[1] for r in rows} == {"critical", "high", "low"}
    assert kpis(data)["Alerts created"] == 3


async def test_ioc_digest_counts_everything_but_withholds_restricted_tlp_values(session):
    now = utcnow()
    await seed_security_posture(session, now)
    data = await generators.build(session, "ioc_digest", **window(now))
    assert kpis(data)["New IOCs"] == 3
    values = [r[1] for r in table(data, "Highest-confidence new IOCs")]
    assert "203.0.113.45" in values and "c2-one.bad.example" in values
    assert "c2-two.bad.example" not in json.dumps([t.rows for t in data.tables])
    assert dict(table(data, "New IOCs by type")) == {"domain": 2, "ipv4": 1}


async def test_kev_exposure_lists_kev_cves_with_open_matches(session):
    now = utcnow()
    await seed_security_posture(session, now)
    data = await generators.build(session, "kev_exposure", **window(now))
    rows = {r[0]: r for r in table(data, "KEV CVEs with open matches")}
    assert set(rows) == {"CVE-2024-3400", "CVE-2023-4966"}
    assert rows["CVE-2023-4966"][5] == 1  # mitigated match not counted
    k = kpis(data)
    assert (k["KEV CVEs with open matches"], k["Open KEV matches"], k["Past CISA due date"]) == (2, 2, 2)
    assert k["Added to KEV in period"] == 1 and k["Known ransomware use"] == 1


async def test_breach_exposure_is_aggregates_only(session):
    now = utcnow()
    await seed_security_posture(session, now)
    data = await generators.build(session, "breach_exposure", **window(now))
    by_breach = {r[0]: r[1:] for r in table(data, "Exposures by breach")}
    assert by_breach["Adobe"] == [2, 1] and by_breach["Sensitive breach (name withheld)"] == [1, 1]
    assert dict(table(data, "Exposures by status")) == {"new": 1, "closed": 1, "triaged": 1}
    csv_text = render.render_csv(data).decode("utf-8-sig")
    pdf = pdf_text(render.render_pdf(data))  # decoded content streams (raw ASCII85 may contain "@")
    for text in (csv_text, pdf):
        assert "@" not in text and "SensitiveForum" not in text and "Sensitive Forum" not in text
        assert "jane" not in text and "***" not in text


async def test_unknown_report_type_is_rejected(session):
    with pytest.raises(ValueError):
        await generators.build(session, "everything", **window(utcnow()))


# --------------------------------------------------------------------------- service


async def test_ad_hoc_generation_stores_file_hash_expiry_and_processing_record(session, reports_dir):
    user = await make_user(session)
    report = await service.create_report(session, report_type="alert_digest", fmt="csv", generated_by=user.id)
    await session.commit()
    assert report.status == "pending"
    assert report.expires_at - report.created_at == dt.timedelta(days=90)
    assert report.period_end - report.period_start == dt.timedelta(days=7)

    assert await service.generate_report(report.id) == "done"

    await session.refresh(report)
    path = storage.resolve(report.storage_key)
    assert report.storage_key == f"{report.created_at:%Y}/{report.created_at:%m}/{report.id}.csv"
    assert path.is_relative_to(reports_dir.resolve())
    content = path.read_bytes()
    assert report.sha256 == hashlib.sha256(content).hexdigest() and report.size_bytes == len(content)
    (record,) = (await session.execute(select(ProcessingRecord))).scalars().all()
    assert (record.check_type, record.subject_type, record.subject_ref) == (
        "report_generation",
        "report",
        str(report.id),
    )
    assert (record.performed_by, record.performed_by_system, record.outcome) == (user.id, None, "success")
    assert record.lawful_basis == "legitimate_interests" and record.lia_ref
    assert record.result_summary["format"] == "csv"

    assert await service.generate_report(report.id) == "done"  # idempotent
    assert len((await session.execute(select(ProcessingRecord))).scalars().all()) == 1


async def test_retention_policy_sets_the_expiry(session, reports_dir):
    policy = await session.get(RetentionPolicy, "reports")
    policy.retention_days = 30
    report = await service.create_report(session, report_type="executive_summary", fmt="pdf")
    assert report.expires_at - report.created_at == dt.timedelta(days=30)


async def test_failed_generation_is_recorded_without_leaking_paths(session, reports_dir, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError(28, "No space left on device", "/data/reports/2026/11/x.pdf")

    monkeypatch.setattr(storage, "write_report", broken)
    report = await service.create_report(session, report_type="executive_summary", fmt="pdf")
    await session.commit()

    assert await service.generate_report(report.id) == "failed"

    await session.refresh(report)
    assert report.status == "failed" and "No space left on device" in report.error
    assert "/data/reports" not in report.error
    assert report.storage_key is None and report.sha256 is None
    (record,) = (await session.execute(select(ProcessingRecord))).scalars().all()
    assert (record.outcome, record.performed_by_system) == ("failed", "report-scheduler")


async def test_schedule_generates_due_definitions_and_advances_next_run(session, reports_dir):
    now = utcnow()
    due = ReportDefinition(name="Weekly exec", report_type="executive_summary", format="pdf",
                           schedule_cron="0 7 * * 1", timezone="Asia/Tashkent",
                           next_run_at=now - dt.timedelta(minutes=1))  # fmt: skip
    later = ReportDefinition(name="Later", report_type="alert_digest", format="csv", schedule_cron="0 7 * * *",
                             next_run_at=now + dt.timedelta(hours=1))  # fmt: skip
    disabled = ReportDefinition(name="Off", report_type="alert_digest", format="csv", schedule_cron="0 7 * * *",
                                enabled=False, next_run_at=now - dt.timedelta(hours=1))  # fmt: skip
    session.add_all([due, later, disabled])
    await session.commit()

    generated = await service.run_schedule(now=now)

    (report,) = (await session.execute(select(Report))).scalars().all()
    assert generated == [report.id]
    assert (report.definition_id, report.status, report.format, report.generated_by) == (due.id, "done", "pdf", None)
    assert report.period_end == now and report.period_start == now - dt.timedelta(days=7)
    await session.refresh(due)
    assert due.last_run_at == now
    assert due.next_run_at == schedule.next_run("0 7 * * 1", "Asia/Tashkent", now)
    await session.refresh(later)
    await session.refresh(disabled)
    assert later.last_run_at is None and disabled.last_run_at is None
    assert await service.run_schedule(now=now) == []


async def test_schedule_recovers_stale_pending_ad_hoc_reports(session, reports_dir):
    report = await service.create_report(session, report_type="ioc_digest", fmt="csv")
    report.created_at = utcnow() - dt.timedelta(minutes=10)
    await session.commit()
    assert await service.run_schedule() == [report.id]
    await session.refresh(report)
    assert report.status == "done"


@pytest.fixture
def smtp(monkeypatch, settings_env):
    settings_env(smtp_host="smtp.example.com", smtp_from="sentinel@example.com")
    sent = []

    async def fake_send(message, **kwargs):
        sent.append(message)
        return {}, "250 OK"

    monkeypatch.setattr(mailer.aiosmtplib, "send", fake_send)
    return sent


@respx.mock
@pytest.mark.parametrize("attach", [True, False])
async def test_scheduled_report_is_delivered_to_recipient_channels(session, reports_dir, smtp, monkeypatch, attach):
    fake_dns(monkeypatch)
    email = await make_output_channel(session, type="email", config={"recipients": ["ciso@example.com"]})
    hook = await make_output_channel(session, type="webhook", secret=HMAC_KEY)
    now = utcnow()
    definition = ReportDefinition(name="Weekly KEV", report_type="kev_exposure", format="csv",
                                  schedule_cron="0 7 * * 1", filters={"attach": attach},
                                  recipient_channel_ids=[email.id, hook.id, uuid.uuid4()],
                                  next_run_at=now - dt.timedelta(minutes=1))  # fmt: skip
    session.add(definition)
    await session.commit()
    route = respx.post(HOOK_URL).mock(return_value=httpx.Response(200))

    (report_id,) = await service.run_schedule(now=now)

    report = await session.get(Report, report_id)
    link = f"http://testserver/reports/{report_id}"
    (message,) = smtp
    assert link in message.get_body(("plain",)).get_content()
    attachments = list(message.iter_attachments())
    if attach:
        (part,) = attachments
        assert part.get_filename().endswith(".csv") and part.get_content_type() == "text/csv"
        assert hashlib.sha256(part.get_payload(decode=True)).hexdigest() == report.sha256
    else:
        assert attachments == []
    payload = json.loads(route.calls.last.request.content)
    assert (payload["type"], payload["event_type"], payload["url"]) == ("report", "report.ready", link)
    assert payload["details"]["sha256"] == report.sha256
    (delivery_audit,) = [a for a in await audit_entries(session) if a.action == "report.deliver"]
    assert [c["ok"] for c in delivery_audit.details["channels"]] == [True, True]


async def audit_entries(session):
    from app.models import AuditLog

    return list((await session.execute(select(AuditLog).order_by(AuditLog.id))).scalars())


async def test_large_reports_are_never_attached(session, reports_dir, smtp, monkeypatch):
    monkeypatch.setattr(service, "MAX_ATTACHMENT_BYTES", 10)
    email = await make_output_channel(session, type="email", config={"recipients": ["ciso@example.com"]})
    definition = ReportDefinition(name="Exec", report_type="executive_summary", format="pdf", filters={"attach": True},
                                  recipient_channel_ids=[email.id], schedule_cron="0 7 * * 1",
                                  next_run_at=utcnow() - dt.timedelta(minutes=1))  # fmt: skip
    session.add(definition)
    await session.commit()
    await service.run_schedule()
    (message,) = smtp
    assert list(message.iter_attachments()) == []


# --------------------------------------------------------------------------- celery wiring


def test_report_tasks_and_beat_schedule(monkeypatch):
    from app.workers.celery_app import celery_app

    assert tasks.BEAT_SCHEDULE["reports-schedule"]["task"] == "sentinel.reports.schedule"
    assert tasks.BEAT_SCHEDULE["reports-schedule"]["schedule"] == 60.0
    assert {"sentinel.reports.schedule", "sentinel.reports.generate"} <= set(celery_app.tasks)
    sent = []
    monkeypatch.setattr(tasks.generate, "delay", lambda *args: sent.append(args))
    report_id = uuid.uuid4()
    tasks.enqueue_generate(report_id)
    assert sent == [(str(report_id),)]


async def test_breach_factory_sanity(session):
    """Guard for the aggregates test: the breach factory accepts the flags used above."""
    breach = await make_breach(session, name="Check", is_sensitive=True)
    assert isinstance(breach, Breach) and breach.is_sensitive
