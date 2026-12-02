"""The ``report`` sink: normalize, mask, canonicalize, dedupe and store regional items (no raw text, ever)."""

import datetime as dt
import hashlib

from sqlalchemy import func, select, text

from app.feeds import base
from app.models import EventOutbox, RegionalItem, RetentionPolicy
from app.regional import sink as report_sink
from tests.helpers.regional_factories import make_report_context, report

NOW = dt.datetime(2026, 12, 2, 10, 0, tzinfo=dt.UTC)
EMAIL = "a.karimov@pochta.example.uz"
CARD = "4111 1111 1111 1111"
PHONE = "+998 90 123 45 67"


async def items(session):
    return list(
        (await session.execute(select(RegionalItem).order_by(RegionalItem.fetched_at, RegionalItem.title))).scalars()
    )


async def created_events(session):
    rows = await session.execute(
        select(EventOutbox).where(EventOutbox.event_type == "regional.item_created").order_by(EventOutbox.id)
    )
    return list(rows.scalars())


def test_the_report_sink_registers_on_plugin_import():
    import app.regional.connectors  # noqa: F401 - registration side effect

    assert base.SINKS["report"] is report_sink.store_reports


async def test_raw_personal_data_never_reaches_the_database(session):
    ctx = await make_report_context(session, now=NOW)
    observation = report(
        title=f"Leak: contact {EMAIL} now",
        text=f"<p>Customer card <b>{CARD}</b>, phone {PHONE}, mail {EMAIL}.</p> IOC 185.100.87.202 CVE-2024-3400",
        url=f"https://news.example/leak?utm_source=tg&id=7&email={EMAIL}#comments",
    )

    counts = await report_sink.store_reports(ctx, [observation])
    await session.commit()

    assert (counts.created, counts.updated, counts.rejected) == (1, 0, 0)
    [item] = await items(session)
    assert item.title == "Leak: contact [EMAIL] now"
    assert item.snippet == "Customer card [CARD], phone [PHONE], mail [EMAIL]. IOC 185.100.87.202 CVE-2024-3400"
    assert item.canonical_url == "https://news.example/leak?id=7&email=[EMAIL]"
    assert item.contains_personal_data is True
    assert item.redaction_counts == {"email": 3, "card": 1, "phone": 1}
    dump = await session.scalar(text("SELECT row_to_json(r)::text FROM regional_items r"))
    events = await session.scalar(text("SELECT coalesce(string_agg(payload::text, ' '), '') FROM event_outbox"))
    for raw in (EMAIL, CARD, CARD.replace(" ", ""), PHONE, "901234567"):
        assert raw not in dump and raw not in events


async def test_item_fields_hashes_status_record_and_retention(session):
    await session.execute(
        RetentionPolicy.__table__.update()
        .where(RetentionPolicy.data_class == "regional_items")
        .values(retention_days=30)
    )
    ctx = await make_report_context(session, now=NOW)
    published = dt.datetime(2026, 12, 1, 8, 30, tzinfo=dt.UTC)
    observation = report(
        external_id="  guid-42  ",
        url="HTTPS://News.Example:443/a/b?utm_medium=x&fbclid=abc&gclid=def&q=1",
        title="  UZCERT &amp; partners:\n\n new   <i>phishing</i> wave ",
        text="<script>alert(1)</script><div>Body&nbsp;text</div>",
        published_at=published,
        language="uz",
    )
    await report_sink.store_reports(ctx, [observation])
    await session.commit()

    [item] = await items(session)
    assert item.title == "UZCERT & partners: new phishing wave"
    assert item.snippet == "Body text"
    assert item.external_id == "guid-42"
    assert item.canonical_url == "https://news.example/a/b?q=1"
    assert item.url_sha256 == hashlib.sha256(b"https://news.example/a/b?q=1").hexdigest()
    expected_content = hashlib.sha256(b"uzcert & partners: new phishing wave\nbody text").hexdigest()
    assert item.content_sha256 == expected_content
    assert (item.status, item.language, item.published_at) == ("new", "uz", published)
    assert (item.source_id, item.run_id, item.processing_record_id) == (
        ctx.source.id,
        ctx.run.id,
        ctx.run.processing_record_id,
    )
    assert item.fetched_at == NOW and item.last_seen_at == NOW
    assert item.retention_until == NOW + dt.timedelta(days=30)
    assert (item.contains_personal_data, item.redaction_counts) == (False, {})
    assert (item.countries, item.category, item.severity, item.incident_id) == ([], None, None, None)

    [event] = await created_events(session)
    assert (event.entity_type, event.entity_id) == ("regional_item", str(item.id))
    assert event.payload == {"item_id": str(item.id), "source_key": ctx.source.key, "status": "new"}


async def test_long_text_is_cut_on_a_word_boundary_after_masking(session):
    ctx = await make_report_context(session, now=NOW)
    words = " ".join(f"word{i}" for i in range(400))
    observation = report(title="T " * 400, text=f"{words} contact {EMAIL}")
    await report_sink.store_reports(ctx, [observation])
    [item] = await items(session)
    assert len(item.title) <= 500 and len(item.snippet) <= 1000
    assert not item.snippet.endswith(" ") and item.snippet.split(" ")[-1].startswith("word")
    assert item.title.endswith("T")
    long_email_first = report(external_id="g2", url=None, title="x", text=f"{EMAIL} " + "y" * 2000)
    await report_sink.store_reports(ctx, [long_email_first])
    stored = await session.scalar(select(RegionalItem.snippet).where(RegionalItem.external_id == "g2"))
    assert stored.startswith("[EMAIL]") and EMAIL not in stored


async def test_resightings_only_touch_last_seen(session):
    ctx = await make_report_context(session, now=NOW)
    first = report(external_id="guid-1", url="https://news.example/1", title="Original")
    by_url = report(external_id=None, url="https://news.example/2?utm_campaign=x", title="By URL")
    assert (await report_sink.store_reports(ctx, [first, by_url])).created == 2
    await session.commit()

    later = dt.datetime(2026, 12, 2, 12, 0, tzinfo=dt.UTC)
    ctx.now = later
    again = [
        report(external_id="guid-1", url="https://news.example/1-renamed", title="Edited title"),
        report(external_id=None, url="https://news.example/2", title="Edited too"),
        report(external_id="guid-9", url="https://news.example/9", title="New one"),
        report(external_id="guid-9", url="https://news.example/9", title="Duplicate in the same batch"),
    ]
    counts = await report_sink.store_reports(ctx, again)
    await session.commit()

    assert (counts.created, counts.updated) == (1, 3)
    session.expire_all()
    stored = {i.title: i for i in await items(session)}
    assert set(stored) == {"Original", "By URL", "New one"}
    assert stored["Original"].last_seen_at == later and stored["Original"].fetched_at == NOW
    assert stored["Original"].canonical_url == "https://news.example/1"
    assert stored["By URL"].last_seen_at == later
    assert len(await created_events(session)) == 3


async def test_sources_do_not_dedupe_against_each_other(session):
    alpha = await make_report_context(session, "alpha_rss", now=NOW)
    beta = await make_report_context(session, "beta_rss", now=NOW)
    same = report(external_id="guid-1", url="https://news.example/shared")
    assert (await report_sink.store_reports(alpha, [same])).created == 1
    assert (await report_sink.store_reports(beta, [same])).created == 1
    assert await session.scalar(select(func.count()).select_from(RegionalItem)) == 2


async def test_empty_reports_are_rejected_and_bad_urls_are_dropped(session):
    ctx = await make_report_context(session, now=NOW)
    counts = await report_sink.store_reports(
        ctx,
        [
            report(title="  ", text="<p> </p>", external_id="empty"),
            report(title="", text="Only a body here", external_id="body-only", url="javascript:alert(1)"),
            report(title="No URL", url="not a url", external_id=None),
        ],
    )
    assert (counts.created, counts.rejected) == (2, 1)
    stored = {i.external_id: i for i in await items(session)}
    assert stored["body-only"].title == "Only a body here" and stored["body-only"].canonical_url is None
    assert stored[None].url_sha256 is None


async def test_unknown_language_codes_are_not_stored(session):
    ctx = await make_report_context(session, now=NOW)
    await report_sink.store_reports(ctx, [report(language="Uzbek language!", external_id="l1")])
    await report_sink.store_reports(ctx, [report(language="ru-RU", external_id="l2", url="https://news.example/l2")])
    langs = dict((await session.execute(select(RegionalItem.external_id, RegionalItem.language))).all())
    assert langs == {"l1": None, "l2": "ru-ru"}


async def test_a_feed_run_stores_masked_items_under_the_runs_regional_record(session, monkeypatch):
    from app.feeds import runner
    from app.models import FeedRun, ProcessingRecord
    from tests.helpers.regional_factories import make_regional_source

    class FakeRss:
        key = "rss"

        async def fetch(self, ctx):
            yield base.Batch(reports=[report(text=f"Write to {EMAIL}", external_id="e2e-1")], cursor={"etag": "1"})

    async def no_publish(event_type, data):
        return None

    base.load_plugins()
    monkeypatch.setitem(base.CONNECTORS, "rss", FakeRss)
    monkeypatch.setattr(runner, "publish_realtime", no_publish)
    await make_regional_source(session, "e2e_rss")
    await session.commit()

    outcome = await runner.run_feed("e2e_rss", now=NOW)

    assert outcome.status == "success"
    session.expire_all()
    run = await session.get(FeedRun, outcome.run_id)
    record = await session.get(ProcessingRecord, run.processing_record_id)
    [item] = await items(session)
    assert (run.created, item.run_id, item.processing_record_id) == (1, run.id, record.id)
    assert record.check_type == "regional_watch" and item.snippet == "Write to [EMAIL]"
