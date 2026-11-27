"""Breach catalogue sync: every HIBP field lands in ``breaches``, re-syncs update in place, descriptions are clean."""

from __future__ import annotations

import datetime as dt

import respx
from sqlalchemy import func, select

from app.exposure import catalog, hibp
from app.models import Breach
from tests.helpers.exposure_factories import HIBP, catalog_entry, load_fixture


@respx.mock
async def test_sync_breaches_inserts_the_catalogue_with_every_field(session):
    route = respx.get(f"{HIBP}/breaches").respond(200, json=load_fixture("hibp_breaches.json"))

    counts = await catalog.sync_breaches(session)
    await session.commit()

    assert counts == {"fetched": 7, "created": 7, "updated": 0}
    assert "hibp-api-key" not in route.calls.last.request.headers
    adobe = await session.get(Breach, "Adobe")
    assert adobe.title == "Adobe"
    assert adobe.domain == "adobe.com"
    assert adobe.breach_date == dt.date(2013, 10, 4)
    assert adobe.added_date == dt.datetime(2013, 12, 4, tzinfo=dt.UTC)
    assert adobe.modified_date == dt.datetime(2022, 5, 15, 23, 52, 49, tzinfo=dt.UTC)
    assert adobe.pwn_count == 152445165
    assert adobe.data_classes == ["Email addresses", "Password hints", "Passwords", "Usernames"]
    assert adobe.is_verified is True
    assert (adobe.is_fabricated, adobe.is_sensitive, adobe.is_retired) == (False, False, False)
    assert (adobe.is_spam_list, adobe.is_malware, adobe.is_stealer_log) == (False, False, False)
    assert 'rel="noopener noreferrer"' in adobe.description_sanitized
    assert 'target="_blank"' not in adobe.description_sanitized
    flags = {
        b.name: (b.is_sensitive, b.is_spam_list, b.is_fabricated, b.is_stealer_log)
        for b in (await session.execute(select(Breach))).scalars()
    }
    assert flags["AshleyMadison"] == (True, False, False, False)
    assert flags["OnlinerSpambot"] == (False, True, False, False)
    assert flags["Zoosk"] == (True, False, True, False)
    assert flags["AlienStealerLogs"] == (False, False, False, True)


@respx.mock
async def test_resync_updates_rows_in_place(session):
    entries = load_fixture("hibp_breaches.json")
    respx.get(f"{HIBP}/breaches").respond(200, json=entries)
    await catalog.sync_breaches(session)
    await session.commit()

    changed = [dict(e) for e in entries]
    adobe = next(e for e in changed if e["Name"] == "Adobe")
    adobe.update(PwnCount=152445166, IsRetired=True, ModifiedDate="2026-11-01T10:00:00Z", Description="<p>New</p>")
    respx.get(f"{HIBP}/breaches").respond(200, json=changed)

    counts = await catalog.sync_breaches(session)
    await session.commit()
    session.expire_all()

    assert counts == {"fetched": 7, "created": 0, "updated": 7}
    assert await session.scalar(select(func.count()).select_from(Breach)) == 7
    row = await session.get(Breach, "Adobe")
    assert (row.pwn_count, row.is_retired, row.description_sanitized) == (152445166, True, "<p>New</p>")
    assert row.modified_date == dt.datetime(2026, 11, 1, 10, tzinfo=dt.UTC)


async def test_upsert_breach_stores_one_record(session):
    record = hibp.parse_breach(catalog_entry("AshleyMadison"))

    breach = await catalog.upsert_breach(session, record)
    await session.commit()

    assert breach.name == "AshleyMadison"
    assert breach.is_sensitive is True
    assert "Security questions and answers" in breach.data_classes
    assert (await session.get(Breach, "AshleyMadison")).pwn_count == record.pwn_count
