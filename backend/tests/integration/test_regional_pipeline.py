"""Module 8 pipeline end to end on the test database (synthetic items only; the LLM is a fake provider)."""

import datetime as dt
import uuid
from decimal import Decimal

import pytest
from sqlalchemy import func, select

from app.core.events import load_handlers
from app.models import (
    EventOutbox,
    Ioc,
    IocSighting,
    LlmCache,
    LlmUsageDaily,
    RegionalIncident,
    RegionalItem,
    RegionalItemTombstone,
    RegionalSettings,
)
from app.regional import dictionary
from app.regional import handlers as regional_handlers
from app.regional.llm.base import ClassifyOutput, InvalidOutput, ProviderTimeout
from app.regional.llm.fake import FakeProvider
from app.regional.pipeline import process as pipeline
from app.regional.sink import store_reports as report_sink
from tests.helpers.factories import make_asset
from tests.helpers.regional_factories import (
    make_item,
    make_profile,
    make_regional_source,
    make_report_context,
    report,
    sha,
)
from tests.helpers.vulns_factories import make_vulnerability

NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch, fake_redis):
    dictionary.invalidate_cache()
    queued: list[list[str]] = []
    monkeypatch.setattr(pipeline, "enqueue_nvd_lookup", queued.append)
    yield queued
    dictionary.invalidate_cache()


@pytest.fixture
def nvd_queue(_fresh):
    return _fresh


async def source_with_profile(session, key, *, connector="rss", reliability="C", **profile):
    source = await make_regional_source(session, key, connector=connector, reliability=reliability)
    await make_profile(session, source, **profile)
    return source


async def set_llm(session, **llm):
    row = await session.get(RegionalSettings, 1)
    row.llm = {**(row.llm or {}), **llm}
    await session.commit()


async def run(ids, provider=None, **kw):
    return await pipeline.process_items(ids, provider=provider, now=NOW, lock_wait=0, **kw)


async def reload(session, model, ident):
    return await session.get(model, ident, populate_existing=True)


# --------------------------------------------------------------------------- region filter and status flow


async def test_a_relevant_item_gets_rules_classification_and_an_incident(session):
    source = await source_with_profile(session, "kz_news")
    item = await make_item(
        session,
        source,
        title="Волна DDoS-атак на сайты в Казахстане",
        snippet="Специалисты зафиксировали DDoS-атаки на государственные сайты в Алматы.",
    )
    await session.commit()

    stats = await run([item.id])

    item = await reload(session, RegionalItem, item.id)
    assert stats["relevant"] == 1 and stats["incident_created"] == 1 and stats["llm_disabled"] == 1
    assert item.status == "relevant" and item.countries == ["KZ"] and item.language == "ru"
    assert item.category == "ddos_hacktivism" and item.classifier == "rules" and item.classify_note == "llm_disabled"
    assert item.region_hits["decision"] == "relevant" and item.simhash is not None
    incident = await session.get(RegionalIncident, item.incident_id)
    assert incident.countries == ["KZ"] and incident.category == "ddos_hacktivism"
    assert incident.summary_source == "template" and incident.summary_uz.startswith("Qozog'iston bo'yicha")
    assert incident.source_count == 1 and incident.confidence == Decimal("0.600")  # one C source
    assert incident.retention_until > NOW + dt.timedelta(days=360)


async def test_an_irrelevant_item_is_deleted_and_tombstoned_and_not_stored_again(session):
    source = await source_with_profile(session, "global_news")
    ctx = await make_report_context(session, "global_news")
    await report_sink(ctx, [report(url="https://news.example/ru-banks", title="Хакеры атаковали банки в России")])
    await session.commit()
    [item] = (await session.execute(select(RegionalItem))).scalars()

    stats = await run([item.id])

    assert stats["irrelevant"] == 1
    assert await session.scalar(select(func.count(RegionalItem.id))) == 0
    [tomb] = (await session.execute(select(RegionalItemTombstone))).scalars()
    assert (tomb.source_id, tomb.url_sha256, tomb.content_sha256) == (source.id, item.url_sha256, item.content_sha256)

    ctx = await make_report_context(session, "global_news")
    counts = await report_sink(
        ctx, [report(url="https://news.example/ru-banks", title="Хакеры атаковали банки в России")]
    )
    await session.commit()
    assert counts.created == 0 and await session.scalar(select(func.count(RegionalItem.id))) == 0


async def test_borderline_without_the_llm_needs_review_and_still_gets_an_incident(session):
    source = await source_with_profile(session, "cert_kz", source_type="cert", country_focus=["KZ"])
    item = await make_item(session, source, title="Critical update for a popular CMS", snippet="Install it now.")
    await session.commit()

    await run([item.id])

    item = await reload(session, RegionalItem, item.id)
    assert item.status == "needs_review" and item.incident_id is not None and item.countries == ["KZ"]


async def test_borderline_with_the_llm_follows_the_model(session):
    source = await source_with_profile(session, "cert_kz", source_type="cert", country_focus=["KZ"])
    keep = await make_item(session, source, title="Critical update for a popular CMS", snippet="Install it now.")
    drop = await make_item(session, source, title="Office closed on Friday", snippet="Holiday notice.")
    await session.commit()
    await set_llm(session, enabled=True)

    def answer(inp):
        relevant = "CMS" in inp.title
        return ClassifyOutput(
            relevant=relevant,
            countries=["KZ"] if relevant else [],
            category="vulnerability" if relevant else "other",
            severity="high",
            is_claim=False,
            confidence=85,
            sectors=[],
            summary_uz="Qozog'iston uchun mashhur CMS tizimida zaiflik bo'yicha yangilanish chiqdi, uni o'rnating.",
        )

    provider = FakeProvider(respond=answer)
    stats = await run([keep.id, drop.id], provider)

    kept = await reload(session, RegionalItem, keep.id)
    assert kept.status == "relevant" and kept.classifier == "llm:fake-model" and kept.category == "vulnerability"
    assert kept.summary_uz.startswith("Qozog'iston") and kept.confidence == 85
    assert await reload(session, RegionalItem, drop.id) is None and stats["irrelevant_llm"] == 1
    incident = await session.get(RegionalIncident, kept.incident_id)
    assert incident.summary_source == "llm" and incident.summary_uz == kept.summary_uz
    usage = (await session.execute(select(LlmUsageDaily))).scalar_one()
    assert (usage.provider, usage.model, usage.calls, usage.prompt_tokens) == ("ollama", "fake-model", 2, 200)


async def test_a_relevant_item_the_model_rejects_needs_review(session):
    source = await source_with_profile(session, "kz_news")
    item = await make_item(session, source, title="Phishing wave in Kazakhstan", snippet="Banks warn customers.")
    await session.commit()
    await set_llm(session, enabled=True)

    def no(inp):
        return ClassifyOutput(
            relevant=False, countries=[], category="other", severity="info", is_claim=False, confidence=40,
            sectors=[], summary_uz="",
        )  # fmt: skip

    await run([item.id], FakeProvider(respond=no))
    item = await reload(session, RegionalItem, item.id)
    assert item.status == "needs_review" and item.classify_note == "llm_not_relevant"


# --------------------------------------------------------------------------- LLM fallbacks, cache, cap, gate


@pytest.mark.parametrize(
    ("error", "note"),
    [(InvalidOutput("bad json"), "llm_invalid_output"), (ProviderTimeout("slow"), "llm_timeout")],
)
async def test_llm_failures_fall_back_to_the_rules(session, error, note):
    source = await source_with_profile(session, "uz_news")
    item = await make_item(session, source, title="Toshkentda fishing hujumi", snippet="Bank mijozlari nishonda.")
    await session.commit()
    await set_llm(session, enabled=True)

    stats = await run([item.id], FakeProvider(error=error))

    item = await reload(session, RegionalItem, item.id)
    assert item.status == "relevant" and item.classifier == "rules" and item.classify_note == note
    assert item.category == "phishing_fraud" and stats[note] == 1
    usage = (await session.execute(select(LlmUsageDaily))).scalar_one()
    assert (usage.calls, usage.errors) == (1, 1)


async def test_an_unreachable_provider_is_not_called(session):
    source = await source_with_profile(session, "uz_news")
    item = await make_item(session, source, title="Toshkentda fishing hujumi", snippet="Bank mijozlari nishonda.")
    await session.commit()
    await set_llm(session, enabled=True)
    provider = FakeProvider(healthy=False)

    await run([item.id], provider)

    assert provider.calls == []
    assert (await reload(session, RegionalItem, item.id)).classify_note == "llm_unreachable"


async def test_identical_input_is_served_from_the_cache(session):
    first = await source_with_profile(session, "uz_news_a")
    second = await source_with_profile(session, "uz_news_b")
    texts = {"title": "Toshkentda fishing hujumi", "snippet": "Bank mijozlari nishonda."}
    a = await make_item(session, first, **texts)
    b = await make_item(session, second, **texts)
    await session.commit()
    await set_llm(session, enabled=True)
    provider = FakeProvider()

    stats = await run([a.id, b.id], provider)

    assert len(provider.calls) == 1 and stats["llm_cache_hit"] == 1
    assert await session.scalar(select(func.count()).select_from(LlmCache)) == 1
    usage = (await session.execute(select(LlmUsageDaily))).scalar_one()
    assert (usage.calls, usage.cache_hits) == (1, 1)
    b = await reload(session, RegionalItem, b.id)
    assert b.classifier == "llm:fake-model"


async def test_the_daily_cap_stops_calls(session):
    source = await source_with_profile(session, "uz_news")
    items = [
        await make_item(session, source, title=f"Toshkentda fishing hujumi {i}", snippet=f"Bank {i} mijozlari.")
        for i in range(3)
    ]
    await session.commit()
    await set_llm(session, enabled=True, max_daily_calls=2)
    provider = FakeProvider()

    stats = await run([i.id for i in items], provider)

    assert len(provider.calls) == 2 and stats["llm_cap_reached"] == 1
    last = await reload(session, RegionalItem, items[2].id)
    assert last.classifier == "rules" and last.classify_note == "llm_cap_reached"


async def test_telegram_items_never_reach_the_llm_without_flag_and_legal_ref(session):
    source = await source_with_profile(session, "tg_channel", connector="telegram_web", source_type="telegram_channel")
    item = await make_item(session, source, title="Toshkentda fishing hujumi", snippet="Bank mijozlari nishonda.")
    await session.commit()
    await set_llm(session, enabled=True, telegram_content_allowed=True)  # flag without a legal reference
    provider = FakeProvider()

    await run([item.id], provider)

    assert provider.calls == []
    assert (await reload(session, RegionalItem, item.id)).classify_note == "llm_telegram_blocked"

    other = await make_item(session, source, title="Samarqandda fishing hujumi", snippet="Bank mijozlari.")
    await session.commit()
    await set_llm(session, telegram_legal_ref="LEGAL-TG-2027-01")
    await run([other.id], provider)
    assert len(provider.calls) == 1


async def test_post_validation_drops_a_foreign_country_and_a_bad_summary(session):
    source = await source_with_profile(session, "kz_news")
    item = await make_item(session, source, title="Phishing wave in Almaty", snippet="Banks warn customers.")
    await session.commit()
    await set_llm(session, enabled=True)

    def invented(inp):
        return ClassifyOutput(
            relevant=True, countries=["KZ", "UZ"], category="phishing_fraud", severity="medium", is_claim=False,
            confidence=75, sectors=["banking"],
            summary_uz="O'zbekistonda CVE-2026-55555 orqali fishing hujumlari qayd etildi, ehtiyot bo'ling.",
        )  # fmt: skip

    stats = await run([item.id], FakeProvider(respond=invented))
    item = await reload(session, RegionalItem, item.id)
    assert item.countries == ["KZ"] and item.summary_uz is None and item.sectors == ["banking"]
    assert stats["country_dropped"] == 1 and stats["summary_foreign_country"] == 1


# --------------------------------------------------------------------------- clustering and confidence


async def test_near_duplicates_cluster_and_confidence_counts_independent_families(session):
    a = await source_with_profile(session, "kz_media_a", reliability="B", source_family="kz_media_group")
    b = await source_with_profile(session, "kz_media_b", reliability="C", source_family="kz_media_group")
    c = await source_with_profile(session, "kz_cert", reliability="A", source_family="cert_kz", source_type="cert")
    text = "Хакеры атаковали сайты государственных органов Казахстана в понедельник утром"
    items = [
        await make_item(session, a, title=text, snippet="Сайты были недоступны несколько часов."),
        await make_item(session, b, title=text + ".", snippet="Сайты были недоступны несколько часов!"),
        await make_item(session, c, title=text.upper(), snippet="Сайты были недоступны несколько часов"),
    ]
    await session.commit()

    await run([i.id for i in items[:2]])
    incident_ids = {(await reload(session, RegionalItem, i.id)).incident_id for i in items[:2]}
    [incident_id] = incident_ids
    incident = await session.get(RegionalIncident, incident_id)
    assert (incident.source_count, incident.independent_source_count) == (2, 1)
    assert incident.confidence == Decimal("0.750")  # one family, its best member (B)

    await run([items[2].id])
    incident = await reload(session, RegionalIncident, incident_id)
    assert (await reload(session, RegionalItem, items[2].id)).incident_id == incident_id
    assert (incident.source_count, incident.independent_source_count) == (3, 2)
    assert incident.confidence == Decimal("0.975")  # 1 - (1 - 0.9) * (1 - 0.75)
    assert [e["family"] for e in incident.confidence_breakdown] == ["cert_kz", "kz_media_group"]


async def test_shared_cve_ioc_and_victim_cluster(session):
    news = await source_with_profile(session, "uz_news")
    other = await source_with_profile(session, "kz_news", source_family="kz")
    cve_a = await make_item(session, news, title="Toshkentda CVE-2026-11111 hujumlari", snippet="Yangilang.")
    cve_b = await make_item(session, other, title="Almaty: exploitation of CVE-2026-11111", snippet="Patch now.")
    ioc_a = await make_item(
        session, news, title="Samarqandda fishing", snippet="Havola: hxxps://login-bank[.]example[.]net/a"
    )
    ioc_b = await make_item(
        session, other, title="Phishing in Astana", snippet="Domain login-bank[.]example[.]net reported"
    )
    await session.commit()

    await run([i.id for i in (cve_a, cve_b, ioc_a, ioc_b)])

    rows = {i.id: (await reload(session, RegionalItem, i.id)).incident_id for i in (cve_a, cve_b, ioc_a, ioc_b)}
    assert rows[cve_a.id] == rows[cve_b.id]
    assert rows[ioc_a.id] != rows[ioc_b.id]  # the URL and the bare domain are different IOCs
    incident = await session.get(RegionalIncident, rows[cve_a.id])
    assert incident.cves == ["CVE-2026-11111"] and sorted(incident.countries) == ["KZ", "UZ"]


async def test_a_claim_stays_a_claim_until_a_non_claim_source_joins(session):
    rl = await source_with_profile(
        session, "rl_ca", connector="ransomwarelive", source_type="aggregator", source_family="ransomware_live"
    )
    news = await source_with_profile(session, "uz_news", source_family="uz_news")
    claim = await make_item(
        session,
        rl,
        title="examplegroup ransomware group claims an attack on a transport organization in UZ",
        snippet="This is an unverified claim by the group.",
        claimed_victim="Example Logistics LLC",
        countries=["UZ"],
        sectors=["transport"],
        actors=["examplegroup"],
        is_claim=True,
    )
    await session.commit()
    await run([claim.id])
    claim = await reload(session, RegionalItem, claim.id)
    incident = await session.get(RegionalIncident, claim.incident_id)
    assert incident.is_claim is True and incident.category == "ransomware" and incident.severity == "medium"
    assert incident.victim_disclosure == "sector_only" and incident.claimed_victim == "Example Logistics LLC"

    report_item = await make_item(
        session,
        news,
        title="Toshkentdagi logistika kompaniyasi hujumni tasdiqladi",
        snippet="Kompaniya ransomware hujumi bo'lganini tasdiqladi.",
        claimed_victim="EXAMPLE LOGISTICS",
        is_claim=False,
    )
    await session.commit()
    await run([report_item.id])
    incident = await reload(session, RegionalIncident, claim.incident_id)
    assert (await reload(session, RegionalItem, report_item.id)).incident_id == incident.id
    assert incident.is_claim is False and incident.independent_source_count == 2


# --------------------------------------------------------------------------- indicators, CVEs, assets


async def test_defanged_iocs_go_to_the_indicator_store_and_victim_domains_do_not(session, nvd_queue):
    source = await source_with_profile(session, "uz_cert", reliability="A", source_type="cert", country_focus=["UZ"])
    item = await make_item(
        session,
        source,
        title="Toshkentda bank-victim.uz saytiga hujum",
        snippet="C2 manzili 91[.]203[.]10[.]7, CVE-2026-22222 zaifligi ishlatilgan.",
    )
    await session.commit()

    await run([item.id])

    iocs = list((await session.execute(select(Ioc))).scalars())
    assert [(i.type, i.value) for i in iocs] == [("ipv4", "91.203.10.7")]
    sighting = (await session.execute(select(IocSighting))).scalar_one()
    assert sighting.source_id == source.id and sighting.source_confidence == pipeline.IOC_CONFIDENCE
    item = await reload(session, RegionalItem, item.id)
    assert item.mentions == ["bank-victim.uz"] and item.iocs == [{"type": "ipv4", "value": "91.203.10.7"}]
    assert nvd_queue == [["CVE-2026-22222"]]  # unknown CVE queued once for an NVD lookup
    other = await make_item(session, source, title="Toshkentda yana CVE-2026-22222", snippet="Yangilang.")
    await session.commit()
    await run([other.id])
    assert nvd_queue == [["CVE-2026-22222"]]  # not queued again the same day


async def test_asset_match_only_for_verified_assets(session):
    source = await source_with_profile(session, "uz_news")
    verified = await make_asset(session, type="domain", value="bank-victim.uz")
    await make_asset(session, type="domain", value="unverified.uz", verified=False)
    brand = await make_asset(session, type="brand", value="ExampleBank", monitor_brand=True)
    await make_asset(session, type="brand", value="QuietBrand", monitor_brand=False)
    item = await make_item(
        session,
        source,
        title="Toshkentda ExampleBank mijozlariga fishing hujumi",
        snippet="Soxta sahifalar mail.bank-victim.uz va unverified.uz nomidan, QuietBrand ham tilga olindi.",
    )
    await session.commit()

    stats = await run([item.id])

    events = list(
        (await session.execute(select(EventOutbox).where(EventOutbox.event_type == "regional.asset_match"))).scalars()
    )
    assert stats["asset_match"] == 2
    assert {e.payload["asset_id"] for e in events} == {str(verified.id), str(brand.id)}
    item = await reload(session, RegionalItem, item.id)
    for event in events:
        assert event.payload["incident_id"] == str(item.incident_id) and event.payload["item_id"] == str(item.id)
        assert event.payload["matched"] in {"bank-victim.uz", "examplebank"}
        assert event.payload["source_key"] == "uz_news" and event.payload["countries"] == ["UZ"]


# --------------------------------------------------------------------------- idempotency


async def test_processing_is_idempotent(session):
    source = await source_with_profile(session, "uz_news")
    await make_asset(session, type="domain", value="bank-victim.uz")
    item = await make_item(session, source, title="Toshkentda bank-victim.uz hujumi", snippet="Tafsilotlar.")
    await session.commit()

    first = await run([item.id])
    second = await run([item.id, item.id])

    assert first["relevant"] == 1 and second == {"skipped": 2}
    assert await session.scalar(select(func.count(RegionalIncident.id))) == 1
    count = select(func.count(EventOutbox.id)).where(EventOutbox.event_type == "regional.asset_match")
    assert await session.scalar(count) == 1


async def test_a_failing_item_does_not_stop_the_batch(session, monkeypatch):
    source = await source_with_profile(session, "uz_news")
    bad = await make_item(session, source, title="Samarqandda hujum", snippet="x")
    good = await make_item(session, source, title="Toshkentda hujum", snippet="y")
    await session.commit()
    original = pipeline.process_one

    async def flaky(s, item_id, ctx):
        if item_id == bad.id:
            raise RuntimeError("boom")
        return await original(s, item_id, ctx)

    monkeypatch.setattr(pipeline, "process_one", flaky)
    stats = await run([bad.id, good.id])
    assert stats == {"error": 1, "relevant": 1, "incident_created": 1, "llm_disabled": 1}
    assert (await reload(session, RegionalItem, bad.id)).status == "new"  # picked up by process_pending later


# --------------------------------------------------------------------------- KEV global-critical


def kev_event(cve="CVE-2026-33333"):
    return EventOutbox(
        event_type="vuln.kev_added",
        entity_type="vulnerability",
        entity_id=cve,
        payload={"cve_id": cve, "kev": True, "kev_name": "Example Product Remote Code Execution"},
    )


async def test_kev_additions_create_one_global_critical_incident(session):
    load_handlers()
    await regional_handlers.kev_global_critical(session, kev_event())
    await regional_handlers.kev_global_critical(session, kev_event())  # redelivery
    await session.commit()

    [incident] = (await session.execute(select(RegionalIncident))).scalars()
    assert incident.global_critical and incident.severity == "critical" and incident.category == "vulnerability"
    assert incident.countries == [] and incident.cves == ["CVE-2026-33333"] and incident.is_claim is False
    assert incident.confidence == Decimal("0.900") and incident.confidence_breakdown[0]["family"] == "cisa_kev"
    assert incident.title == "CISA KEV: CVE-2026-33333 (Example Product Remote Code Execution)"
    assert "Global" in incident.summary_uz

    source = await source_with_profile(session, "uz_news")
    await make_vulnerability(session, "CVE-2026-33333", kev=True)
    item = await make_item(session, source, title="Toshkentda CVE-2026-33333 hujumlari", snippet="Yangilang.")
    await session.commit()
    await run([item.id])
    incident = await reload(session, RegionalIncident, incident.id)
    item = await reload(session, RegionalItem, item.id)
    assert item.incident_id == incident.id and item.severity == "high"  # the KEV floor applies to the item
    assert incident.countries == ["UZ"] and incident.severity == "critical" and incident.source_count == 2


async def test_kev_global_critical_can_be_turned_off(session):
    row = await session.get(RegionalSettings, 1)
    row.global_critical_enabled = False
    await session.commit()
    await regional_handlers.kev_global_critical(session, kev_event())
    await session.commit()
    assert await session.scalar(select(func.count(RegionalIncident.id))) == 0


# --------------------------------------------------------------------------- tasks


async def test_pull_enqueues_the_new_items_of_the_run(session, monkeypatch):
    from app.regional import tasks as regional_tasks

    source = await source_with_profile(session, "uz_news")
    ctx = await make_report_context(session, "uz_news")
    await report_sink(ctx, [report(url=f"https://news.example/{i}", external_id=str(i)) for i in range(25)])
    await session.commit()
    sent: list[list[uuid.UUID]] = []

    async def fake_run_feed(key, **kw):
        from app.feeds.runner import RunOutcome

        return RunOutcome(key, "success", run_id=ctx.run.id, created=25)

    monkeypatch.setattr(regional_tasks, "run_feed", fake_run_feed)
    monkeypatch.setattr(regional_tasks, "enqueue_process", lambda ids: sent.append(ids) or 2)
    result = await regional_tasks.pull_source(source.key)

    assert result["process_chunks"] == 2 and len(sent[0]) == 25


async def test_pending_items_are_picked_up_later(session, monkeypatch):
    from app.regional import tasks as regional_tasks

    source = await source_with_profile(session, "uz_news")
    old = await make_item(session, source, fetched_at=NOW - dt.timedelta(minutes=30))
    await make_item(session, source, fetched_at=NOW)
    done = await make_item(session, source, fetched_at=NOW - dt.timedelta(hours=1), status="relevant")
    await session.commit()
    sent: list[list[uuid.UUID]] = []
    monkeypatch.setattr(regional_tasks, "enqueue_process", lambda ids: sent.append(ids) or 1)

    assert await regional_tasks.enqueue_pending(NOW) == 1
    assert sent == [[old.id]] and done.id not in sent[0]


def test_regional_tasks_are_routed_to_the_regional_queue():
    from app.workers.celery_app import QUEUES, celery_app

    assert "regional" in QUEUES
    for name in ("sentinel.regional.pull", "sentinel.regional.process", "sentinel.regional.process_pending"):
        assert name in celery_app.tasks
        assert celery_app.amqp.router.route({}, name)["queue"].name == "regional"


def test_chunking_of_process_tasks(monkeypatch):
    from app.regional import tasks as regional_tasks

    calls = []
    monkeypatch.setattr(regional_tasks.process, "delay", calls.append)
    ids = [uuid.uuid4() for _ in range(45)]
    assert regional_tasks.enqueue_process(ids) == 3
    assert [len(c) for c in calls] == [20, 20, 5] and calls[0][0] == str(ids[0])


__all__ = ["sha"]
