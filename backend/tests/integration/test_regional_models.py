"""Database-level guarantees of the Module 8 tables (CHECKs, uniqueness, single settings row)."""

import datetime as dt
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.models import (
    IpCountryRange,
    RegionalDictionaryTerm,
    RegionalSettings,
    RegionalSourceCandidate,
    RegionalSourceProfile,
)
from tests.helpers.regional_factories import make_admin_user, make_item, make_regional_source, sha


async def _rejected(session, obj):
    async with session.begin_nested():
        session.add(obj)
        with pytest.raises(IntegrityError):
            await session.flush()


def _candidate(**kw):
    values = {
        "key": f"cand_{uuid.uuid4().hex[:8]}",
        "name": "Candidate",
        "url": "https://news.example/feed/",
        "connector": "rss",
        "source_type": "news",
        "suggested_reliability": "B",
    }
    values.update(kw)
    return RegionalSourceCandidate(**values)


async def test_candidates_never_use_onion_and_approval_needs_a_source(session):
    await _rejected(session, _candidate(connector="onion"))
    await _rejected(session, _candidate(country_focus=["UZ", "RU"]))
    await _rejected(session, _candidate(key="Bad Key"))
    await _rejected(session, _candidate(status="approved"))
    await _rejected(session, _candidate(rationale="x" * 501))
    session.add(_candidate(country_focus=["UZ", "KZ"]))
    await session.flush()


async def test_profiles_require_legal_ref_approver_and_known_values(session):
    source = await make_regional_source(session, "uzcert_rss")
    admin = await make_admin_user(session)
    base = {
        "source_id": source.id,
        "source_type": "cert",
        "country_focus": ["UZ"],
        "publication_policy": "auto",
        "legal_ref": "LIA-REG-2026-01",
        "approved_by": admin.id,
        "approved_at": dt.datetime.now(dt.UTC),
        "source_family": "uzcert",
    }
    for bad in ({"legal_ref": "x"}, {"legal_ref": "bad\nref"}, {"legal_ref": "L" * 65}, {"publication_policy": "x"}):
        await _rejected(session, RegionalSourceProfile(**(base | bad)))
    session.add(RegionalSourceProfile(**base))
    await session.flush()
    await session.delete(source)  # profiles go with their source
    await session.flush()
    assert await session.get(RegionalSourceProfile, source.id) is None


async def test_dictionary_terms_are_unique_per_kind_normalized_and_country_even_without_country(session):
    def term(**kw):
        values = {"kind": "keyword", "value": "Kiberhujum", "normalized": "kiberhujum", "weight": 20}
        values.update(kw)
        return RegionalDictionaryTerm(**values)

    session.add(term())
    await session.flush()
    await _rejected(session, term(value="KIBERHUJUM"))  # NULL country does not make a duplicate distinct
    session.add(term(country="UZ"))
    await session.flush()
    await _rejected(session, term(kind="actor", value="Bloody Wolf", normalized="bloody wolf"))  # needs source_ref
    await _rejected(session, term(normalized="other", weight=0))
    await _rejected(session, term(normalized="other2", country="RU"))


async def test_items_hold_hashes_and_known_countries_only(session):
    await make_item(session, countries=["UZ", "KZ"], status="new")
    with pytest.raises(IntegrityError):
        async with session.begin_nested():
            await make_item(session, countries=["CN"])
    with pytest.raises(IntegrityError):
        async with session.begin_nested():
            await make_item(session, url_sha256="NOT-A-HASH")
    item = await make_item(session)
    with pytest.raises(IntegrityError):
        async with session.begin_nested():
            await make_item(session, external_id=item.external_id)  # same source, same external id
    with pytest.raises(IntegrityError):
        async with session.begin_nested():
            await make_item(session, url_sha256=item.url_sha256)
    await make_item(session, external_id=None, url_sha256=None, content_sha256=sha("only-content"))


async def test_settings_row_is_seeded_once_and_single(session):
    settings = await session.get(RegionalSettings, 1)
    assert settings is not None
    assert settings.publication_policy_by_reliability["E"] == "review"
    assert settings.llm == {
        "enabled": False,
        "telegram_content_allowed": False,
        "daily_budget_usd": 0,
        "provider": "ollama",  # Stage 2 (migration 0003)
        "model": None,
        "max_daily_calls": 500,
    }
    assert settings.digest["timezone"] == "Asia/Tashkent" and settings.global_critical_enabled is True
    await _rejected(session, RegionalSettings(id=2))


async def test_ip_ranges_take_cidr_and_answer_containment(session):
    session.add_all(
        [
            IpCountryRange(cidr="84.54.64.0/18", country="UZ", source_date=dt.date(2026, 12, 1)),
            IpCountryRange(cidr="2a00:1fa0::/32", country="KZ", source_date=dt.date(2026, 12, 1)),
        ]
    )
    await session.flush()
    found = await session.scalar(text("SELECT country FROM ip_country_ranges WHERE cidr >>= inet '84.54.70.1'"))
    assert found == "UZ"
    await _rejected(session, IpCountryRange(cidr="1.0.0.0/24", country="CN", source_date=dt.date(2026, 12, 1)))


async def test_seeds_load_candidates_and_dictionary_idempotently(session, engine):
    from sqlalchemy import func, select

    from app.models import RegionalDictionaryTerm, RegionalSourceCandidate
    from app.regional import seeds

    candidates = await session.scalar(select(func.count()).select_from(RegionalSourceCandidate))
    terms = await session.scalar(select(func.count()).select_from(RegionalDictionaryTerm))
    assert candidates == len(seeds.CANDIDATE_SEEDS) == 29
    assert terms == len(seeds.seed_term_specs())
    statuses = set((await session.execute(select(RegionalSourceCandidate.status))).scalars())
    assert statuses == {"proposed"}

    uzcert = await session.scalar(select(RegionalSourceCandidate).where(RegionalSourceCandidate.key == "uzcert_rss"))
    uzcert.name = "UZCERT (edited)"
    uzcert_id = uzcert.id
    await session.commit()
    async with engine.begin() as conn:
        await seeds.apply(conn)
    session.expire_all()
    assert await session.scalar(select(func.count()).select_from(RegionalSourceCandidate)) == 29
    assert await session.scalar(select(func.count()).select_from(RegionalDictionaryTerm)) == terms
    assert (await session.get(RegionalSourceCandidate, uzcert_id)).name == "UZCERT (edited)"
