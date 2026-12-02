"""Image processing (task ``sentinel.media.process``, media worker): one queued image, start to finish.

1. **Claim** the row (``queued`` -> ``processing``; a row left in ``processing`` for 30 minutes is failed by the
   purge task).
2. **Decode** in the sandbox (``decode.py`` under rlimits: 1.5 GiB address space, CPU seconds and wall clock from
   ``SENTINEL_REGIONAL_MEDIA_DECODE_TIMEOUT_SECONDS``, 128 MB written at most): a metadata-free PNG
   ``png/<sha256>.png``. The fetched original is deleted right after, whatever the outcome. A refused image
   (decompression bomb, over 40 megapixels, corrupt, killed by a limit) ends ``rejected`` with no file at all.
3. **OCR** the PNG with Tesseract (``ocr``), keep at most 16,000 characters, mask them with ``redact_text`` and
   store at most 4,000 (``ocr_text``). An OCR failure ends ``failed`` and deletes the PNG: without OCR text the
   personal-data check cannot run, so no LLM is ever called for that image.
4. **Personal data** (``detect.assess``: MRZ, identity-document labels, many personal-data placeholders): the PNG is
   deleted at once, ``contains_personal_data`` is set, every kept item carrying the image goes to ``needs_review``
   (and its incident is published only through the review queue), and nothing goes to any LLM.
5. **Vision** (optional): only when ``media.enabled`` *and* ``media.vision_enabled`` *and* ``llm.enabled`` are on,
   no item carrying the image comes from an onion source (never) or from Telegram (the text gate:
   ``telegram_content_allowed`` with a legal reference opens it; ``app.regional.llm.gate``), a model host is
   configured and healthy, the daily call cap is not reached and the single in-flight LLM lock is free. The model
   sees a copy downscaled to 1024 px (made in the sandbox), never the original. The answer is post-validated against
   the OCR text (``vision.post_validate``). A failure is a reason code in ``note``.

The PNG of a clean image stays in quarantine until ``stored_until`` (7 days at most; ``purge``). Counters only.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import signal
import sys
import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import null, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import get_settings
from app.core.redact import redact_text
from app.db import get_sessionmaker
from app.models import FeedSource, RegionalItem, RegionalMedia, utcnow
from app.models.regional import MAX_OCR_TEXT
from app.regional import dictionary
from app.regional.llm import budget, lock
from app.regional.llm.base import ProviderError
from app.regional.llm.gate import llm_gate
from app.regional.llm.service import DEFAULT_MAX_DAILY_CALLS, model_name
from app.regional.media import detect, policy, storage
from app.regional.media.intake import flag_personal
from app.regional.media.ocr import LANGS, OcrError, run_ocr
from app.regional.media.sandbox import MIB, Limits, run_limited
from app.regional.media.vision import OllamaVision, VisionProvider, post_validate
from app.regional.registry import get_settings_row
from app.regional.sink import cut_words

logger = logging.getLogger(__name__)

DECODE_SCRIPT = Path(__file__).with_name("decode.py")
DECODE_ADDRESS_SPACE = 1536 * MIB
DECODE_FILE_SIZE = 128 * MIB
THUMB_SIDE = 1024
MAX_VISION_BYTES = 3 * MIB
RAW_OCR_LIMIT = 16_000
_DEFAULT: Any = object()

Ocr = Callable[[Path], str]


class DecodeError(Exception):
    def __init__(self, code: str, status: str = "rejected") -> None:
        super().__init__(code)
        self.code = code
        self.status = status


def decode(mode: str, args: list[str], *, timeout: float | None = None) -> dict[str, Any]:
    """Run the sandboxed decoder (blocking); its JSON result, or ``DecodeError`` with a reason code."""
    wall = timeout or get_settings().regional_media_decode_timeout_seconds
    outcome = run_limited(
        [sys.executable, "-I", str(DECODE_SCRIPT), mode, *args],
        Limits(
            wall_seconds=wall, cpu_seconds=int(wall), address_space=DECODE_ADDRESS_SPACE, file_size=DECODE_FILE_SIZE
        ),
        cwd=tempfile.gettempdir(),
        max_output=4096,
    )
    if outcome.timed_out:
        raise DecodeError("decode_timeout")
    if outcome.signal == signal.SIGXCPU:
        raise DecodeError("decode_cpu_limit")
    if outcome.signal is not None:
        raise DecodeError("decode_killed")
    try:
        result = json.loads(outcome.stdout.decode("utf-8", errors="replace") or "{}")
    except ValueError:
        result = {}
    if outcome.returncode == 0 and result.get("ok") is True:
        return dict(result)
    error = str(result.get("error") or "failed")
    raise DecodeError(f"decode_{error}"[:64])


def build_vision(llm_settings: dict[str, Any]) -> VisionProvider | None:
    """The configured vision provider (the regional LLM host and model), or ``None`` when none is configured."""
    settings = get_settings()
    if (llm_settings.get("provider") or "ollama") != "ollama" or not settings.regional_llm_url:
        return None
    return OllamaVision(
        settings.regional_llm_url, model_name(llm_settings), timeout=settings.regional_llm_timeout_seconds
    )


def masked_ocr(raw: str) -> tuple[str, dict[str, int]]:
    lines = (" ".join(line.split()) for line in raw[:RAW_OCR_LIMIT].splitlines())
    text = "\n".join(line for line in lines if line)
    result = redact_text(text)
    return cut_words(result.text, MAX_OCR_TEXT), dict(result.counts)


async def _finish(maker: async_sessionmaker[AsyncSession], sha256: str, now: dt.datetime, **values: Any) -> None:
    if "vision" in values and values["vision"] is None:
        values["vision"] = null()  # SQL NULL, not the JSON value null
    async with maker() as session:
        await session.execute(
            update(RegionalMedia).where(RegionalMedia.sha256 == sha256).values(**values, updated_at=now)
        )
        await session.commit()


async def _linked(session: AsyncSession, sha256: str, first_item: Any) -> tuple[set[str], set[str]]:
    """Connectors and countries of every item that carries the image."""
    rows = await session.execute(
        select(FeedSource.connector, RegionalItem.countries)
        .join(FeedSource, FeedSource.id == RegionalItem.source_id)
        .where(or_(RegionalItem.media_sha256.contains([sha256]), RegionalItem.id == first_item))
    )
    connectors: set[str] = set()
    countries: set[str] = set()
    for connector, item_countries in rows.all():
        connectors.add(connector)
        countries.update(item_countries or [])
    return connectors, countries


async def process_media(
    sha256: str,
    *,
    ocr: Ocr | None = None,
    vision: VisionProvider | None = _DEFAULT,
    now: dt.datetime | None = None,
    redis: Any = None,
    lock_wait: float | None = None,
) -> dict[str, int]:
    maker = get_sessionmaker()
    now = now or utcnow()
    stats: Counter[str] = Counter()
    async with maker() as session:
        claimed = (
            await session.execute(
                update(RegionalMedia)
                .where(RegionalMedia.sha256 == sha256, RegionalMedia.status == "queued")
                .values(status="processing", updated_at=now)
                .returning(RegionalMedia.stored_path, RegionalMedia.mime, RegionalMedia.item_id)
            )
        ).first()
        row = await get_settings_row(session)
        media_settings = policy.media_settings(row)
        llm_settings = dict(row.llm or {})
        await session.commit()
    if claimed is None:
        return {"skipped": 1}
    original, mime, first_item = claimed

    # 2. decode in the sandbox; the original goes whatever happens
    png_rel = storage.relative(storage.SANITIZED, sha256, "png")
    src, dst = storage.resolve(original), storage.resolve(png_rel)
    try:
        if src is None or dst is None or not src.is_file():
            raise DecodeError("original_missing", status="failed")
        storage.ensure_dirs()
        info = await asyncio.to_thread(
            decode, "sanitize", [str(src), str(dst), policy.FORMATS[mime][0], str(policy.MAX_IMAGE_PIXELS)]
        )
    except DecodeError as exc:
        storage.delete(png_rel)
        await _finish(maker, sha256, now, status=exc.status, note=exc.code, stored_path=None)
        stats[exc.code] += 1
        return dict(stats)
    finally:
        storage.delete(original)
    width, height = int(info["width"]), int(info["height"])

    # 3. OCR
    try:
        raw = await asyncio.to_thread(ocr or run_ocr, dst)
    except OcrError as exc:
        storage.delete(png_rel)  # without OCR text nothing more can be derived: the copy goes at once
        await _finish(maker, sha256, now, status="failed", note=exc.code, width=width, height=height, stored_path=None)
        stats[exc.code] += 1
        return dict(stats)
    text, counts = masked_ocr(raw)
    verdict = detect.assess(raw[:RAW_OCR_LIMIT], counts)
    del raw

    # 4. personal data: delete now, review, no LLM
    if verdict.personal:
        storage.delete(png_rel)
        async with maker() as session:
            await session.execute(
                update(RegionalMedia)
                .where(RegionalMedia.sha256 == sha256)
                .values(
                    status="done",
                    note=verdict.reason,
                    width=width,
                    height=height,
                    ocr_text=text or None,
                    ocr_langs=LANGS,
                    contains_personal_data=True,
                    stored_path=None,
                    updated_at=now,
                )
            )
            stats["items_to_review"] += await flag_personal(session, sha256, also=[first_item] if first_item else [])
            await session.commit()
        stats["personal_data"] += 1
        return dict(stats)

    # 5. vision (every gate must be open)
    kind, described, note = await _vision(
        maker,
        sha256,
        dst,
        text,
        first_item,
        media_settings=media_settings,
        llm_settings=llm_settings,
        provider=build_vision(llm_settings) if vision is _DEFAULT else vision,
        now=now,
        redis=redis,
        lock_wait=lock_wait,
        stats=stats,
    )
    await _finish(
        maker,
        sha256,
        now,
        status="done",
        note=note,
        width=width,
        height=height,
        ocr_text=text or None,
        ocr_langs=LANGS,
        image_kind=kind,
        vision=described,
        stored_path=png_rel,
    )
    stats["done"] += 1
    return dict(stats)


async def _vision(
    maker: async_sessionmaker[AsyncSession],
    sha256: str,
    png: Path,
    ocr_text: str,
    first_item: Any,
    *,
    media_settings: dict[str, Any],
    llm_settings: dict[str, Any],
    provider: VisionProvider | None,
    now: dt.datetime,
    redis: Any,
    lock_wait: float | None,
    stats: Counter[str],
) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """``(image_kind, vision json, note)``; the note is a reason code when the model was not used."""
    try:
        if not (media_settings.get("enabled") is True and media_settings.get("vision_enabled") is True):
            return None, None, None
        if llm_settings.get("enabled") is not True:
            return None, None, _count(stats, "llm_disabled")
        async with maker() as session:
            connectors, countries = await _linked(session, sha256, first_item)
            matcher = await dictionary.get_matcher(session)
        gates = sorted({gate for c in connectors if (gate := llm_gate(c, llm_settings)) is not None})
        if gates:  # onion (always) or Telegram without the legal gate: checked before anything is prepared or called
            return None, None, _count(stats, gates[0])
        if provider is None:
            return None, None, _count(stats, "llm_not_configured")
        health = await provider.health()
        if not health.reachable:
            return None, None, _count(stats, "llm_unreachable")
        if not health.model_present:
            return None, None, _count(stats, "llm_model_missing")
        cap = int(llm_settings.get("max_daily_calls") or DEFAULT_MAX_DAILY_CALLS)
        async with maker() as session:
            if await budget.calls_today(session, provider.name, now) >= cap:
                return None, None, _count(stats, "llm_cap_reached")
        with tempfile.TemporaryDirectory(prefix="sentinel-vision-") as tmp:
            small = Path(tmp) / "vision.png"
            try:
                await asyncio.to_thread(decode, "thumb", [str(png), str(small), str(THUMB_SIDE)])
            except DecodeError:
                return None, None, _count(stats, "vision_input_failed")
            data = small.read_bytes()
        if len(data) > MAX_VISION_BYTES:
            return None, None, _count(stats, "vision_input_too_large")
        timeout = get_settings().regional_llm_timeout_seconds
        async with lock.inflight(ttl=timeout, wait=timeout if lock_wait is None else lock_wait, redis=redis) as ok:
            if not ok:
                return None, None, _count(stats, "llm_busy")
            async with maker() as session:
                if await budget.calls_today(session, provider.name, now) >= cap:
                    return None, None, _count(stats, "llm_cap_reached")
            try:
                result = await provider.describe(data)
            except ProviderError as exc:
                await budget.record_usage(maker, provider.name, provider.model, now, calls=1, errors=1)
                return None, None, _count(stats, exc.code)
        await budget.record_usage(
            maker,
            provider.name,
            provider.model,
            now,
            calls=1,
            prompt_tokens=result.prompt_tokens,
            output_tokens=result.output_tokens,
        )
        validated = post_validate(result.output, ocr_text, matcher, item_countries=sorted(countries))
        stats.update(validated.reasons)
        stats["vision_call"] += 1
        return validated.image_kind, validated.as_json(model=result.model), None
    finally:
        closer = getattr(provider, "aclose", None)
        if closer is not None:
            await closer()


def _count(stats: Counter[str], code: str) -> str:
    stats[code] += 1
    return code
