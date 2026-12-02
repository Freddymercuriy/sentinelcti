"""Module 8 stage 5 (image analysis) against the database: toggles, intake host pinning and dedupe, processing with
a mocked OCR and a fake vision model, the personal-data and Telegram gates, purges, the publication cap and the API.
Every image is generated in code (tests/helpers/media_images.py); HTTP is mocked with respx."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
from pathlib import Path

import pytest
import respx
from sqlalchemy import func, select

from app.core.privacy import purge_expired
from app.models import AuditLog, FeedSource, RegionalIncident, RegionalItem, RegionalMedia, RegionalSettings
from app.regional import dictionary
from app.regional import fetch as rf
from app.regional.llm.base import ProviderTimeout
from app.regional.media import intake, process, purge
from app.regional.media import tasks as media_tasks
from app.regional.media.refs import ImageRef
from app.regional.media.vision import FakeVision, VisionOutput
from app.regional.pipeline import process as pipeline
from app.regional.publish import sender
from app.regional.sink import store_reports as report_sink
from tests.helpers import media_images as images
from tests.helpers.regional_factories import (
    make_item,
    make_profile,
    make_regional_source,
    make_report_context,
    report,
)

NOW = dt.datetime(2026, 12, 7, 9, 0, tzinfo=dt.UTC)
HOST = "news.example"
IMG = f"https://{HOST}/uploads/leak.jpg"
CDN = "https://cdn4.telesco.pe/file/Yx9Q2bW7kLmN3pR8sT1uV4wX6zA0cD5eF7gH9jK2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hJ4.jpg"
CLEAN_OCR = "HACKED BY Silent Lynx\nportal.example.uz\nyour data is ours"
MRZ_OCR = "P<UZBEXAMPLE<<SAMPLE<<<<<<<<<<<<<<<<<<<<<<<<<\nAA00000004UZB9001015M3001014<<<<<<<<<<<<<<06"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def media_env(settings_env, tmp_path, monkeypatch, fake_redis):
    from app.config import get_settings

    settings_env(regional_media_dir=str(tmp_path / "media"))

    async def public(host: str) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(rf, "RESOLVER", public)
    queued: dict[str, list] = {"process": [], "intake": [], "purge": []}
    monkeypatch.setattr(intake, "enqueue_process", lambda shas: queued["process"].extend(shas))
    monkeypatch.setattr(purge, "enqueue_process", lambda shas: queued["process"].extend(shas))
    monkeypatch.setattr(purge, "enqueue_intake", lambda ids: queued["intake"].extend(ids))
    monkeypatch.setattr(pipeline, "enqueue_media_intake", lambda ids: queued["intake"].extend(ids))
    monkeypatch.setattr(pipeline, "enqueue_nvd_lookup", lambda ids: None)
    monkeypatch.setattr(media_tasks, "enqueue_purge", lambda: queued["purge"].append(1))
    dictionary.invalidate_cache()
    yield queued
    dictionary.invalidate_cache()
    get_settings.cache_clear()


async def set_media(session, *, enabled=True, vision=False, llm=False, telegram_allowed=False):
    row = await session.get(RegionalSettings, 1, populate_existing=True)
    row.media = {"enabled": enabled, "vision_enabled": vision}
    llm_settings = {**(row.llm or {}), "enabled": llm}
    if telegram_allowed:
        llm_settings |= {"telegram_content_allowed": True, "telegram_legal_ref": "LEGAL-2026-01"}
    row.llm = llm_settings
    await session.commit()


async def web_item(session, *, urls=(IMG,), status="relevant", key="example_rss", connector="rss", **kw):
    src = await session.scalar(select(FeedSource).where(FeedSource.key == key))
    if src is None:
        config = {"url": f"https://{HOST}/feed/", "allowed_hosts": ["img.news-cdn.example"]}
        src = await make_regional_source(session, key, connector=connector, config=config)
        await make_profile(session, src)
    item = await make_item(session, src, status=status, media_urls=list(urls), **kw)
    await session.commit()
    return item


def mock_host(mock, host=HOST, *, robots=404):
    mock.get(f"https://{host}/robots.txt").respond(robots)


def mock_image(mock, url=IMG, data=None, content_type="image/jpeg"):
    return mock.get(url).respond(
        200, content=data if data is not None else images.jpeg_with_gps(), headers={"Content-Type": content_type}
    )


async def run_intake(item_id):
    clock = FakeClock()
    return await intake.intake_item(item_id, now=NOW, sleep=clock.sleep, clock=clock)


async def reload(session, model, ident):
    return await session.get(model, ident, populate_existing=True)


def media_files(tmp_path: Path) -> list[str]:
    root = tmp_path / "media"
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()) if root.exists() else []


def ocr_returning(text: str):
    calls: list[Path] = []

    def run(path: Path) -> str:
        assert path.read_bytes().startswith(b"\x89PNG")  # OCR only ever sees the sanitized PNG
        calls.append(path)
        return text

    run.calls = calls  # type: ignore[attr-defined]
    return run


async def fetched_image(session, *, data=None, content_type="image/jpeg", **item_kw):
    """An item whose image went through intake (the row is ``queued`` and the original is in quarantine)."""
    item = await web_item(session, **item_kw)
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock)
        mock_image(mock, data=data, content_type=content_type)
        await run_intake(item.id)
    sha = hashlib.sha256(data if data is not None else images.jpeg_with_gps()).hexdigest()
    return item, sha


# --------------------------------------------------------------------------- toggles: off means nothing is fetched


async def test_with_media_off_the_sink_keeps_no_image_urls(session):
    ctx = await make_report_context(session, "media_rss", config={"url": f"https://{HOST}/feed/"})
    await report_sink(ctx, [report(media=[ImageRef(IMG)])])
    await session.commit()

    [item] = (await session.execute(select(RegionalItem))).scalars()
    assert item.media_urls == []


async def test_with_media_on_the_sink_keeps_allowed_urls_only(session):
    await set_media(session)
    config = {"url": f"https://{HOST}/feed/", "allowed_hosts": ["img.news-cdn.example"]}
    ctx = await make_report_context(session, "media_rss", config=config)
    refs = [ImageRef(IMG), ImageRef("https://img.news-cdn.example/a.png"), ImageRef("https://tracker.example/x.jpg")]
    await report_sink(ctx, [report(media=refs)])
    await session.commit()

    [item] = (await session.execute(select(RegionalItem))).scalars()
    assert item.media_urls == [IMG, "https://img.news-cdn.example/a.png"]


async def test_intake_with_media_off_fetches_nothing_and_drops_the_urls(session):
    item = await web_item(session)  # URLs stored while media was on, then an admin turned it off
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(IMG)
        stats = await run_intake(item.id)
    assert stats == {"media_disabled": 1} and not route.called
    assert (await reload(session, RegionalItem, item.id)).media_urls == []
    assert await session.scalar(select(func.count()).select_from(RegionalMedia)) == 0


async def test_the_tick_drops_waiting_urls_and_queues_no_purge_while_media_is_off(session, media_env):
    item = await web_item(session)
    assert await media_tasks.media_tick(NOW) == {"purge_queued": 0, "urls_dropped_items": 1}
    assert (await reload(session, RegionalItem, item.id)).media_urls == [] and media_env["purge"] == []

    await set_media(session)
    assert (await media_tasks.media_tick(NOW))["purge_queued"] == 1 and media_env["purge"] == [1]


# --------------------------------------------------------------------------- pipeline -> intake


async def test_the_pipeline_queues_intake_for_kept_items_with_image_urls_only(session, media_env):
    await set_media(session)
    kept = await web_item(
        session,
        status="new",
        title="Волна DDoS-атак на сайты в Казахстане",
        snippet="Специалисты зафиксировали DDoS-атаки на государственные сайты в Алматы.",
    )
    dropped = await web_item(session, status="new", title="Хакеры атаковали банки в России", snippet="Москва")

    stats = await pipeline.process_items([kept.id, dropped.id], provider=None, now=NOW, lock_wait=0)

    assert stats["relevant"] == 1 and stats["irrelevant"] == 1 and stats["media_intake"] == 1
    assert media_env["intake"] == [kept.id]


async def test_an_unprocessed_item_is_not_claimed_by_intake(session):
    await set_media(session)
    item = await web_item(session, status="new")
    assert await run_intake(item.id) == {"not_ready": 1}
    assert (await reload(session, RegionalItem, item.id)).media_urls == [IMG]


# --------------------------------------------------------------------------- intake


async def test_intake_fetches_into_quarantine_and_queues_processing(session, media_env, tmp_path):
    await set_media(session)
    item = await web_item(session)
    data = images.jpeg_with_gps()
    sha = hashlib.sha256(data).hexdigest()
    with respx.mock(assert_all_called=True) as mock:
        mock_host(mock)
        route = mock_image(mock, data=data)
        stats = await run_intake(item.id)

    assert stats["fetched"] == 1 and stats["queued"] == 1
    assert "image/" in route.calls.last.request.headers["accept"]
    row = await session.get(RegionalMedia, sha)
    assert (row.status, row.mime, row.item_id, row.stored_path) == (
        "queued",
        "image/jpeg",
        item.id,
        f"incoming/{sha}.jpg",
    )
    assert row.stored_until == NOW + dt.timedelta(days=7)
    assert media_files(tmp_path) == [f"incoming/{sha}.jpg"]
    path = tmp_path / "media" / row.stored_path
    assert path.read_bytes() == data and oct(path.stat().st_mode & 0o777) == "0o600"
    item = await reload(session, RegionalItem, item.id)
    assert item.media_urls == [] and item.media_sha256 == [sha] and media_env["process"] == [sha]


async def test_intake_never_leaves_the_pinned_hosts(session):
    await set_media(session)
    item = await web_item(
        session, urls=["https://tracker.example/x.jpg", "http://news.example/a.jpg", "https://10.0.0.5/b.jpg"]
    )
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route()
        stats = await run_intake(item.id)
    assert stats == {"urls_dropped": 3, "no_urls": 1} and not route.called


async def test_a_redirect_to_another_host_is_refused(session):
    await set_media(session)
    item = await web_item(session)
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock)
        mock.get(IMG).respond(302, headers={"Location": "https://evil.example/x.jpg"})
        evil = mock.get("https://evil.example/x.jpg")
        stats = await run_intake(item.id)
    assert stats["fetch_RedirectRefused"] == 1 and not evil.called
    assert await session.scalar(select(func.count()).select_from(RegionalMedia)) == 0


@pytest.mark.parametrize(
    ("data", "content_type", "reason"),
    [
        (images.png(), "image/jpeg", "rejected_type_mismatch"),
        (b"<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml", "rejected_unsupported_type"),
        (images.with_zip(images.jpeg()), "image/jpeg", "rejected_polyglot"),
    ],
)
async def test_wrong_types_and_polyglots_never_reach_the_quarantine(session, tmp_path, data, content_type, reason):
    await set_media(session)
    item = await web_item(session)
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock)
        mock_image(mock, data=data, content_type=content_type)
        stats = await run_intake(item.id)
    assert stats[reason] == 1 and media_files(tmp_path) == []
    assert await session.scalar(select(func.count()).select_from(RegionalMedia)) == 0


async def test_an_image_over_five_megabytes_is_cut_off_while_streaming(session, tmp_path):
    await set_media(session)
    item = await web_item(session)
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock)
        mock.get(IMG).respond(200, content=b"\xff\xd8\xff" + b"\0" * (5 * 1024 * 1024 + 10))
        stats = await run_intake(item.id)
    assert stats["rejected_too_large"] == 1 and media_files(tmp_path) == []


async def test_the_same_image_is_stored_once_and_linked_to_every_item(session, media_env):
    await set_media(session)
    _, sha = await fetched_image(session)
    second = await web_item(session)
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock)
        mock_image(mock)
        stats = await run_intake(second.id)
    assert stats["deduplicated"] == 1 and "queued" not in stats and media_env["process"] == [sha]
    assert (await reload(session, RegionalItem, second.id)).media_sha256 == [sha]
    assert await session.scalar(select(func.count()).select_from(RegionalMedia)) == 1


async def test_a_known_personal_data_image_sends_the_new_item_to_review(session):
    await set_media(session)
    _, sha = await fetched_image(session)
    row = await session.get(RegionalMedia, sha)
    row.status, row.contains_personal_data, row.stored_path = "done", True, None
    await session.commit()
    second = await web_item(session)
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock)
        mock_image(mock)
        stats = await run_intake(second.id)
    second = await reload(session, RegionalItem, second.id)
    assert stats["personal_data_known"] == 1
    assert second.status == "needs_review" and second.contains_personal_data


async def test_telegram_web_images_are_fetched_from_the_telegram_cdn(session):
    await set_media(session)
    item = await web_item(session, urls=[CDN], key="tg_example", connector="telegram_web")
    with respx.mock(assert_all_called=True) as mock:
        mock_host(mock, "cdn4.telesco.pe")
        mock_image(mock, url=CDN)
        stats = await run_intake(item.id)
    assert stats["queued"] == 1


async def test_onion_and_mtproto_sources_never_fetch_images(session):
    await set_media(session)
    for key, connector in (("onion_example", "onion"), ("mtproto_example", "telegram_mtproto")):
        item = await web_item(session, urls=[CDN], key=key, connector=connector)
        with respx.mock(assert_all_called=False) as mock:
            route = mock.route()
            assert await run_intake(item.id) == {"not_eligible": 1}
        assert not route.called


# --------------------------------------------------------------------------- processing


async def test_processing_sanitizes_reads_masks_and_deletes_the_original(session, tmp_path):
    await set_media(session)
    _, sha = await fetched_image(session)
    ocr = ocr_returning(CLEAN_OCR + "\ncontact admin@example.com")

    stats = await process.process_media(sha, ocr=ocr, vision=None, now=NOW)

    row = await reload(session, RegionalMedia, sha)
    assert stats == {"done": 1} and len(ocr.calls) == 1
    assert (row.status, row.width, row.height, row.stored_path) == ("done", 64, 48, f"png/{sha}.png")
    assert "admin@example.com" not in row.ocr_text and "HACKED BY Silent Lynx" in row.ocr_text
    assert row.ocr_langs == "rus+eng+uzb+uzb_cyrl+kaz+kir+tgk" and row.vision is None and row.image_kind is None
    assert media_files(tmp_path) == [f"png/{sha}.png"]  # the original is gone
    png = (tmp_path / "media" / row.stored_path).read_bytes()
    assert b"Exif" not in png and b"ExampleCam" not in png  # the EXIF GPS block of the input was not copied


async def test_a_decompression_bomb_is_rejected_and_leaves_no_file(session, tmp_path):
    await set_media(session)
    _, sha = await fetched_image(session, data=images.png_header(30_000, 30_000), content_type="image/png")
    ocr = ocr_returning("never")

    stats = await process.process_media(sha, ocr=ocr, vision=None, now=NOW)

    row = await reload(session, RegionalMedia, sha)
    assert row.status == "rejected" and row.note == "decode_decompression_bomb" and row.stored_path is None
    assert stats == {"decode_decompression_bomb": 1} and ocr.calls == [] and media_files(tmp_path) == []


async def test_without_ocr_nothing_is_derived_no_llm_is_called_and_the_copy_goes(session, tmp_path):
    from app.regional.media.ocr import OcrUnavailable

    await set_media(session, vision=True, llm=True)
    _, sha = await fetched_image(session)
    vision = FakeVision()

    def broken(path: Path) -> str:
        raise OcrUnavailable("tesseract is not installed")

    stats = await process.process_media(sha, ocr=broken, vision=vision, now=NOW, lock_wait=0)

    row = await reload(session, RegionalMedia, sha)
    assert stats == {"ocr_unavailable": 1} and vision.calls == [] and media_files(tmp_path) == []
    assert (row.status, row.note, row.stored_path, row.ocr_text) == ("failed", "ocr_unavailable", None, None)


async def test_a_second_process_task_for_the_same_image_does_nothing(session):
    await set_media(session)
    _, sha = await fetched_image(session)
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=None, now=NOW)
    assert await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=None, now=NOW) == {"skipped": 1}


async def test_personal_documents_never_reach_the_llm_and_their_file_goes_at_once(session, tmp_path):
    await set_media(session, vision=True, llm=True)
    item, sha = await fetched_image(session)
    vision = FakeVision()

    stats = await process.process_media(sha, ocr=ocr_returning(MRZ_OCR), vision=vision, now=NOW, lock_wait=0)

    row = await reload(session, RegionalMedia, sha)
    item = await reload(session, RegionalItem, item.id)
    assert vision.calls == [] and stats["personal_data"] == 1 and stats["items_to_review"] == 1
    assert row.contains_personal_data and row.note == "mrz" and row.stored_path is None and row.vision is None
    assert row.ocr_text  # only the masked derived text is kept
    assert media_files(tmp_path) == []
    assert item.status == "needs_review" and item.contains_personal_data


async def test_vision_runs_only_with_both_switches_and_the_llm_on(session):
    await set_media(session, vision=False, llm=True)
    _, sha = await fetched_image(session)
    vision = FakeVision()
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)
    assert vision.calls == [] and (await reload(session, RegionalMedia, sha)).note is None

    await set_media(session, vision=True, llm=False)
    _, sha2 = await fetched_image(session, data=images.jpeg(color=(10, 200, 10)))
    await process.process_media(sha2, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)
    assert vision.calls == [] and (await reload(session, RegionalMedia, sha2)).note == "llm_disabled"


async def test_vision_output_is_post_validated_and_stored(session):
    await set_media(session, vision=True, llm=True)
    _, sha = await fetched_image(session)

    def respond(png: bytes) -> VisionOutput:
        assert png.startswith(b"\x89PNG")
        return VisionOutput(
            image_kind="defacement",
            visible_domains=["portal.example.uz", "invented.example.kz"],
            visible_orgs=[],
            visible_actors=["Silent Lynx"],
            description_uz="Rasmda buzib kirilgan veb-sayt sahifasi va hujumchilar xabari ko'rsatilgan.",
        )

    vision = FakeVision(respond=respond)
    stats = await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)

    row = await reload(session, RegionalMedia, sha)
    assert len(vision.calls) == 1 and stats["vision_call"] == 1 and stats["domain_not_in_ocr"] == 1
    assert row.image_kind == "defacement" and row.status == "done"
    assert row.vision["visible_domains"] == ["portal.example.uz"] and row.vision["visible_actors"] == ["Silent Lynx"]
    assert row.vision["description_uz"].startswith("Rasmda") and row.vision["dropped"] == {"domain_not_in_ocr": 1}
    assert row.vision["model"] == "fake-vision" and "prompt_version" in row.vision


async def test_telegram_images_never_reach_the_llm_without_the_legal_basis(session):
    await set_media(session, vision=True, llm=True)
    item = await web_item(session, urls=[CDN], key="tg_example", connector="telegram_web")
    with respx.mock(assert_all_called=False) as mock:
        mock_host(mock, "cdn4.telesco.pe")
        mock_image(mock, url=CDN)
        await run_intake(item.id)
    sha = hashlib.sha256(images.jpeg_with_gps()).hexdigest()
    vision = FakeVision()

    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)

    assert vision.calls == [] and (await reload(session, RegionalMedia, sha)).note == "telegram_gate"


async def test_the_same_image_on_a_web_and_a_telegram_item_stays_behind_the_gate(session):
    await set_media(session, vision=True, llm=True)
    _, sha = await fetched_image(session)
    tg = await web_item(session, urls=[CDN], key="tg_example", connector="telegram_web", media_sha256=[sha])
    del tg
    vision = FakeVision()
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)
    assert vision.calls == [] and (await reload(session, RegionalMedia, sha)).note == "telegram_gate"


async def test_an_image_shared_with_an_onion_item_never_reaches_the_llm(session):
    await set_media(session, vision=True, llm=True, telegram_allowed=True)  # no setting opens the onion gate
    _, sha = await fetched_image(session)
    await web_item(session, urls=[], key="onion_example", connector="onion", media_sha256=[sha])
    vision = FakeVision()
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)
    assert vision.calls == [] and (await reload(session, RegionalMedia, sha)).note == "onion_gate"


async def test_a_vision_failure_is_a_reason_code_and_counted(session):
    await set_media(session, vision=True, llm=True)
    _, sha = await fetched_image(session)
    vision = FakeVision(error=ProviderTimeout("slow"))
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)
    row = await reload(session, RegionalMedia, sha)
    assert row.status == "done" and row.note == "llm_timeout" and row.vision is None


async def test_the_daily_cap_stops_vision_calls(session):
    from app.regional.llm import budget

    await set_media(session, vision=True, llm=True)
    row = await session.get(RegionalSettings, 1)
    row.llm = {**row.llm, "max_daily_calls": 1}
    await session.commit()
    from app import db as dbmod

    await budget.record_usage(dbmod.get_sessionmaker(), "ollama", "fake-vision", NOW, calls=1)
    _, sha = await fetched_image(session)
    vision = FakeVision()
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=vision, now=NOW, lock_wait=0)
    assert vision.calls == [] and (await reload(session, RegionalMedia, sha)).note == "llm_cap_reached"


# --------------------------------------------------------------------------- purges


async def test_the_retention_purge_deletes_files_at_their_deadline(session, tmp_path):
    await set_media(session)
    _, sha = await fetched_image(session)
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=None, now=NOW)
    assert media_files(tmp_path) == [f"png/{sha}.png"]

    counts = await purge_expired(session, now=NOW + dt.timedelta(days=6))
    await session.commit()
    assert counts["regional_media_files"] == 0 and media_files(tmp_path) == [f"png/{sha}.png"]

    counts = await purge_expired(session, now=NOW + dt.timedelta(days=7, minutes=1))
    await session.commit()
    row = await reload(session, RegionalMedia, sha)
    assert counts["regional_media_files"] == 1 and media_files(tmp_path) == []
    assert row.stored_path is None and row.ocr_text  # the derived fields stay (180 days)


async def test_a_legal_hold_does_not_extend_the_file_deadline_but_a_shorter_policy_shortens_it(session, tmp_path):
    from app.models import RetentionPolicy

    await set_media(session)
    files = await session.get(RetentionPolicy, "regional_media_files")
    files.legal_hold, files.retention_days = True, 30
    await session.commit()
    await fetched_image(session)
    counts = await purge_expired(session, now=NOW + dt.timedelta(days=8))
    await session.commit()
    assert counts["regional_media_files"] == 1 and media_files(tmp_path) == []

    files = await session.get(RetentionPolicy, "regional_media_files", populate_existing=True)
    files.legal_hold, files.retention_days = False, 2
    await session.commit()
    _, sha2 = await fetched_image(session, data=images.jpeg(color=(1, 2, 3)))
    counts = await purge_expired(session, now=NOW + dt.timedelta(days=2, hours=1))
    await session.commit()
    row = await reload(session, RegionalMedia, sha2)
    assert counts["regional_media_files"] == 1 and row.status == "failed" and row.note == "file_expired"


async def test_derived_rows_expire_after_180_days_and_orphans_go_with_their_items(session):
    await set_media(session)
    _, sha = await fetched_image(session)
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=None, now=NOW)

    counts = await purge_expired(session, now=NOW + dt.timedelta(days=30))
    await session.commit()
    assert counts["regional_media_derived"] == 0 and await session.get(RegionalMedia, sha) is not None

    counts = await purge_expired(session, now=NOW + dt.timedelta(days=181))
    await session.commit()
    assert counts["regional_media_derived"] == 1

    other, sha2 = await fetched_image(session, data=images.jpeg(color=(9, 9, 9)))
    await session.delete(await session.get(RegionalItem, other.id))
    await session.commit()
    counts = await purge_expired(session, now=NOW)
    await session.commit()
    assert counts["regional_media_derived"] == 1 and await session.get(RegionalMedia, sha2) is None


async def test_the_media_worker_purge_enforces_deadlines_and_sweeps_orphan_files(session, tmp_path, media_env):
    await set_media(session)
    _, sha = await fetched_image(session)
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=None, now=NOW)
    orphan = tmp_path / "media" / "incoming" / f"{'0' * 64}.jpg"
    orphan.write_bytes(b"left behind")
    old = (NOW - dt.timedelta(hours=2)).timestamp()
    os.utime(orphan, (old, old))
    fresh = tmp_path / "media" / "incoming" / f"{'1' * 64}.jpg"
    fresh.write_bytes(b"being written")  # its row commits in a moment: an hour's grace
    recent = (NOW - dt.timedelta(minutes=5)).timestamp()
    os.utime(fresh, (recent, recent))

    stats = await purge.purge_media(NOW)
    assert stats.get("sweep_orphans") == 1 and not orphan.exists() and fresh.exists()
    assert (tmp_path / "media" / "png" / f"{sha}.png").exists()

    png = tmp_path / "media" / "png" / f"{sha}.png"
    os.utime(png, (NOW.timestamp(), NOW.timestamp()))  # written at NOW (the test clock), not at the real time
    stats = await purge.purge_media(NOW + dt.timedelta(days=7) - 2 * purge.PURGE_EVERY)
    assert stats.get("files_due", 0) == 0 and stats.get("sweep_expired", 0) == 0 and png.exists()

    # the deadline falls before the next run (15 minutes): the file goes now, never after its deadline
    stats = await purge.purge_media(NOW + dt.timedelta(days=7, minutes=-10))
    assert stats["files_due"] == 1 and stats["files_deleted"] == 1
    assert not (tmp_path / "media" / "png" / f"{sha}.png").exists()
    assert (await reload(session, RegionalMedia, sha)).stored_path is None


async def test_the_media_worker_purge_fails_stale_rows_and_requeues_lost_tasks(session, media_env):
    await set_media(session)
    _, stale = await fetched_image(session)
    _, lost = await fetched_image(session, data=images.jpeg(color=(5, 5, 5)))
    waiting = await web_item(session)
    row = await session.get(RegionalMedia, stale)
    row.status, row.updated_at = "processing", NOW - dt.timedelta(hours=1)
    lost_row = await session.get(RegionalMedia, lost)
    lost_row.updated_at = NOW - dt.timedelta(hours=1)
    item = await session.get(RegionalItem, waiting.id)
    item.fetched_at = NOW - dt.timedelta(hours=1)
    await session.commit()
    media_env["process"].clear()

    stats = await purge.purge_media(NOW)

    assert stats["stale_failed"] == 1 and stats["requeued"] == 1 and stats["intake_requeued"] == 1
    assert media_env["process"] == [lost] and media_env["intake"] == [waiting.id]
    row = await reload(session, RegionalMedia, stale)
    assert (row.status, row.note, row.stored_path) == ("failed", "stale", None)


# --------------------------------------------------------------------------- publication cap


async def test_an_incident_with_a_personal_data_image_is_capped_at_review(session):
    await set_media(session)
    item, sha = await fetched_image(session)
    incident = RegionalIncident(
        title="t",
        category="defacement",
        severity="high",
        countries=["UZ"],
        first_seen_at=NOW,
        last_seen_at=NOW,
        retention_until=NOW + dt.timedelta(days=365),
    )
    session.add(incident)
    await session.flush()
    item = await session.get(RegionalItem, item.id)
    item.incident_id = incident.id
    await session.commit()

    facts = (await sender.incident_facts(session, [incident.id]))[incident.id]
    assert facts.personal_media is False

    row = await session.get(RegionalMedia, sha)
    row.contains_personal_data, row.stored_path = True, None
    await session.commit()
    facts = (await sender.incident_facts(session, [incident.id]))[incident.id]
    assert facts.personal_media is True
    assert sender.decision_for(incident, facts, {g: "auto" for g in "ABCDEF"}) == "review"


# --------------------------------------------------------------------------- API


async def test_item_and_incident_detail_show_derived_media_fields_only(session, make_client):
    await set_media(session)
    item, sha = await fetched_image(session)
    await process.process_media(sha, ocr=ocr_returning(CLEAN_OCR), vision=None, now=NOW)
    viewer = await make_client("viewer")

    detail = (await viewer.get(f"/api/v1/regional/items/{item.id}")).json()
    [media] = detail["media"]
    assert detail["media_count"] == 1 and media["sha256"] == sha and media["status"] == "done"
    assert media["quarantined"] is True and "HACKED BY Silent Lynx" in media["ocr_text"]
    assert "stored_path" not in media and "png/" not in str(detail) and "incoming/" not in str(detail)
    listed = (await viewer.get("/api/v1/regional/items")).json()["items"]
    assert [i["media_count"] for i in listed] == [1]
    assert (await viewer.get(f"/api/v1/regional/items/{sha[:8]}")).status_code == 422


async def test_masked_ocr_text_of_personal_documents_is_for_reviewers_only(session, make_client):
    await set_media(session)
    item, sha = await fetched_image(session)
    await process.process_media(sha, ocr=ocr_returning(MRZ_OCR), vision=None, now=NOW)
    viewer, analyst = await make_client("viewer"), await make_client("analyst")

    [seen_by_viewer] = (await viewer.get(f"/api/v1/regional/items/{item.id}")).json()["media"]
    [seen_by_analyst] = (await analyst.get(f"/api/v1/regional/items/{item.id}")).json()["media"]
    assert seen_by_viewer["contains_personal_data"] and seen_by_viewer["ocr_text"] is None
    assert seen_by_analyst["ocr_text"] and seen_by_analyst["note"] == "mrz"


async def test_media_settings_default_off_and_changes_are_audited(session, make_client):
    admin, analyst = await make_client("admin"), await make_client("analyst")
    assert (await admin.get("/api/v1/regional/settings")).json()["media"] == {"enabled": False, "vision_enabled": False}

    body = {"enabled": True, "vision_enabled": False}
    assert (await analyst.put("/api/v1/regional/settings/media", json=body)).status_code == 403
    resp = await admin.put("/api/v1/regional/settings/media", json=body)
    assert resp.status_code == 200 and resp.json()["media"] == body
    assert (await admin.put("/api/v1/regional/settings/media", json=body | {"extra": 1})).status_code == 422
    await admin.put("/api/v1/regional/settings/media", json=body)  # no change, no audit row

    audits = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "regional.settings.media"))).scalars().all()
    )
    assert len(audits) == 1 and audits[0].details["changed"] == ["enabled"]
    row = await reload(session, RegionalSettings, 1)
    assert row.media == {"enabled": True, "vision_enabled": False}
