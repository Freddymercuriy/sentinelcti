"""Real Tesseract OCR (marker ``ocr``): skipped when the ``tesseract`` binary or one of the seven language packs is
missing (the media-worker image has them; CI runs this file in the ``backend-ocr`` job). With
``SENTINEL_REQUIRE_OCR=1`` (set in that job) nothing is skipped: a missing binary or pack fails the tests.

    cd backend && uv run pytest tests/unit/test_regional_media_ocr.py -m ocr -p no:cacheprovider
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from app.regional.media import detect
from app.regional.media.ocr import LANGS, OcrTimeout, run_ocr
from app.regional.media.process import decode, masked_ocr
from tests.helpers import media_images as images

pytestmark = pytest.mark.ocr


def _languages() -> set[str]:
    exe = shutil.which("tesseract")
    if exe is None:
        return set()
    listed = subprocess.run([exe, "--list-langs"], capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    # one language per line after a header line with spaces; read both streams (older builds print to stderr)
    return {line.strip() for line in (listed.stdout + "\n" + listed.stderr).splitlines() if line.strip().isidentifier()}


MISSING = set(LANGS.split("+")) - _languages()
REQUIRED = os.environ.get("SENTINEL_REQUIRE_OCR") == "1"
needs_tesseract = pytest.mark.skipif(
    bool(MISSING) and not REQUIRED, reason=f"tesseract or language data missing: {sorted(MISSING)}"
)


def test_the_ocr_environment_is_complete_when_required():
    if not REQUIRED:
        pytest.skip("SENTINEL_REQUIRE_OCR is not set")
    assert shutil.which("tesseract") is not None and MISSING == set()


@needs_tesseract
def test_tesseract_reads_a_generated_screenshot_through_the_sandbox(tmp_path):
    src = tmp_path / "in.png"
    src.write_bytes(images.text_image(["HACKED BY EXAMPLE TEAM", "contact admin@example.com"]))
    clean = tmp_path / "clean.png"
    decode("sanitize", [str(src), str(clean), "PNG", "40000000"])

    raw = run_ocr(clean, timeout=120)

    assert "HACKED" in raw.upper() and "EXAMPLE" in raw.upper()
    masked, counts = masked_ocr(raw)
    assert "admin@example.com" not in masked and counts.get("email") == 1
    assert detect.assess(raw, counts) == detect.Verdict(False)


@needs_tesseract
def test_the_ocr_timeout_is_enforced(tmp_path):
    src = tmp_path / "in.png"
    src.write_bytes(images.text_image(["SLOW"], size=(2400, 1600)))
    with pytest.raises(OcrTimeout):
        run_ocr(src, timeout=0.01)
