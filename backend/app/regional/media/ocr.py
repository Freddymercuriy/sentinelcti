"""Tesseract OCR of a sanitized PNG, as a child process under rlimits and a timeout (``app.regional.media.sandbox``).

Tesseract 5.5.0 from Debian trixie with the ``rus``, ``eng``, ``uzb``, ``uzb_cyrl``, ``kaz``, ``kir`` and ``tgk``
language data (``tesseract-ocr-*`` packages of ``tesseract-lang`` 4.1.0; there is no Turkmen data). It only ever
reads the PNG the sandboxed decoder wrote, never a fetched original. ``OMP_THREAD_LIMIT=1`` keeps it to one thread.
The text is returned raw (it is masked by the caller before anything is stored) and is never logged.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from app.config import get_settings
from app.regional.media.sandbox import MIB, Limits, run_limited

LANGS = "rus+eng+uzb+uzb_cyrl+kaz+kir+tgk"
ADDRESS_SPACE = 2048 * MIB  # seven language models and the page image
MAX_TEXT_BYTES = 256 * 1024


class OcrError(Exception):
    code = "ocr_failed"


class OcrUnavailable(OcrError):
    code = "ocr_unavailable"


class OcrTimeout(OcrError):
    code = "ocr_timeout"


def tesseract_path() -> str | None:
    return shutil.which(get_settings().regional_tesseract_cmd)


def run_ocr(png: Path, *, timeout: float | None = None) -> str:
    """The text Tesseract reads in ``png`` (raw, unmasked); ``OcrError`` subclasses on failure."""
    exe = tesseract_path()
    if exe is None:
        raise OcrUnavailable("tesseract is not installed")
    wall = timeout or get_settings().regional_media_ocr_timeout_seconds
    outcome = run_limited(
        [exe, str(png), "stdout", "-l", LANGS],
        Limits(wall_seconds=wall, cpu_seconds=int(wall), address_space=ADDRESS_SPACE, file_size=MIB),
        env={"OMP_THREAD_LIMIT": "1"},
        cwd=str(png.parent),
        max_output=MAX_TEXT_BYTES,
    )
    if outcome.timed_out:
        raise OcrTimeout("tesseract did not finish in time")
    if not outcome.ok:
        raise OcrError(f"tesseract failed (exit {outcome.returncode})")
    return outcome.stdout.decode("utf-8", errors="replace")
