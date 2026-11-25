import datetime as dt
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.core import privacy
from app.core.privacy import ProcessingBasis
from app.models import Alert, Ioc, ProcessingRecord, Report, RetentionPolicy
from tests.helpers.factories import make_alert, make_ioc, make_processing_record, make_report, utcnow


def _record(**overrides):
    values = {
        "check_type": "feed_ingest",
        "subject_type": "feed_source",
        "subject_ref": "nvd",
        "lawful_basis": "legitimate_interests",
        "purpose": "Threat intelligence for network security",
        "lia_ref": "LIA-1",
        "performed_by_system": "scheduler",
        "retention_until": utcnow() + dt.timedelta(days=30),
    }
    values.update(overrides)
    return ProcessingRecord(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"lia_ref": None},
        {"lawful_basis": "consent", "consent_ref": None},
        {"lawful_basis": "because-we-can"},
        {"purpose": "short"},
        {"performed_by_system": None},
        {"check_type": "person_lookup"},
    ],
)
async def test_database_rejects_checks_without_a_valid_lawful_basis(session, overrides):
    session.add(_record(**overrides))
    with pytest.raises(IntegrityError):
        await session.flush()
    await session.rollback()


def test_basis_model_requires_matching_references():
    with pytest.raises(ValidationError):
        ProcessingBasis(lawful_basis="legitimate_interests", purpose="Detect credential exposure")
    with pytest.raises(ValidationError):
        ProcessingBasis(lawful_basis="consent", purpose="Fraud scoring at signup")
    with pytest.raises(ValidationError):
        ProcessingBasis(lawful_basis="contract", purpose="short")
    ok = ProcessingBasis(lawful_basis="contract", purpose="Fraud prevention at signup")
    assert ok.lawful_basis == "contract"


def test_system_basis_uses_legitimate_interests_with_configured_lia():
    basis = privacy.system_basis("feed_ingest")
    assert basis.lawful_basis == "legitimate_interests"
    assert basis.lia_ref == get_settings().default_lia_ref
    assert len(basis.purpose) >= 10


async def test_open_and_close_processing_record(session):
    rec = await privacy.open_record(
        session,
        check_type="hibp_domain_search",
        subject_type="asset",
        subject_ref=str(uuid.uuid4()),
        basis=ProcessingBasis(
            lawful_basis="legitimate_interests", purpose="Detect compromised employee credentials", lia_ref="LIA-7"
        ),
        performed_by_system="scheduler",
    )
    await session.commit()
    assert rec.outcome == "running"
    await privacy.close_record(session, rec, outcome="success", result_summary={"new_exposures": 2, "ok": True})
    await session.commit()
    await session.refresh(rec)
    assert rec.outcome == "success"
    assert rec.finished_at is not None
    assert rec.result_summary == {"new_exposures": 2, "ok": True}
    assert rec.retention_until > utcnow() + dt.timedelta(days=3 * 365 - 2)


@pytest.mark.parametrize("summary", [{"emails": ["a@example.com"]}, {"who": "bob@example.com"}, {"nested": {"x": 1}}])
async def test_result_summary_rejects_personal_or_structured_data(session, summary):
    rec = await make_processing_record(session)
    with pytest.raises(ValueError):
        await privacy.close_record(session, rec, outcome="success", result_summary=summary)


async def test_open_record_requires_a_performer(session):
    with pytest.raises(ValueError):
        await privacy.open_record(
            session,
            check_type="feed_ingest",
            subject_type="feed_source",
            subject_ref="nvd",
            basis=privacy.system_basis("feed_ingest"),
        )


async def test_retention_purge_deletes_only_expired_data(session, tmp_path, settings_env):
    settings_env(report_storage_dir=str(tmp_path))
    now = utcnow()
    old = now - dt.timedelta(days=400)
    # IOCs: expired long ago (purge), expired recently (keep), active (keep)
    purge_ioc = await make_ioc(session, status="expired", last_seen=old - dt.timedelta(days=30), expires_at=old)
    keep_ioc = await make_ioc(session, status="expired", expires_at=now - dt.timedelta(days=10))
    active_ioc = await make_ioc(session, status="active")
    # Alerts: resolved long ago (purge), resolved recently (keep), open and old (keep)
    old_alert = await make_alert(session, status="resolved", resolved_at=old)
    await make_alert(session, status="resolved", resolved_at=now - dt.timedelta(days=5))
    await make_alert(session, status="new")
    await session.execute(update(Alert).where(Alert.id == old_alert.id).values(updated_at=old))
    # Processing records: expired & unreferenced (purge), still within retention (keep)
    await make_processing_record(session, retention_until=now - dt.timedelta(days=1))
    await make_processing_record(session, retention_until=now + dt.timedelta(days=1))
    # Reports: expired (purge row and file), current (keep)
    report_file = tmp_path / "old.csv"
    report_file.write_text("x")
    await make_report(session, storage_key="old.csv", expires_at=now - dt.timedelta(days=1))
    await make_report(session, expires_at=now + dt.timedelta(days=1))
    await session.commit()

    counts = await privacy.purge_expired(session, now=now)
    await session.commit()

    assert counts["iocs_expired"] == 1
    assert counts["alerts_closed"] == 1
    assert counts["processing_records"] == 1
    assert counts["reports"] == 1
    remaining_iocs = set((await session.execute(select(Ioc.id))).scalars())
    assert remaining_iocs == {keep_ioc.id, active_ioc.id}
    assert purge_ioc.id not in remaining_iocs
    assert len((await session.execute(select(Alert))).scalars().all()) == 2
    assert len((await session.execute(select(Report))).scalars().all()) == 1
    assert not Path(report_file).exists()


async def test_legal_hold_blocks_purge(session):
    old = utcnow() - dt.timedelta(days=400)
    ioc = await make_ioc(session, status="expired", last_seen=old - dt.timedelta(days=30), expires_at=old)
    await session.execute(
        update(RetentionPolicy).where(RetentionPolicy.data_class == "iocs_expired").values(legal_hold=True)
    )
    await session.commit()
    counts = await privacy.purge_expired(session)
    await session.commit()
    assert counts["iocs_expired"] == 0
    assert (await session.get(Ioc, ioc.id)) is not None
