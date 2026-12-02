"""One live vision call to the local model (deselected by default; run with ``-m live``).

    cd backend && uv run pytest tests/unit/test_regional_media_live.py -m live -p no:cacheprovider

Uses ``SENTINEL_REGIONAL_LLM_URL`` (default ``http://127.0.0.1:11434``) and ``SENTINEL_REGIONAL_LLM_MODEL``
(default ``qwen3.5:9b``). A synthetic image generated in code; exactly one ``/api/chat`` call, no health check.
"""

import os

import pytest

from app.regional.dictionary import Matcher
from app.regional.media.vision import OllamaVision, post_validate
from app.regional.seeds import seed_term_specs
from tests.helpers import media_images as images

pytestmark = pytest.mark.live

OCR = "HACKED BY EXAMPLE TEAM\nportal.example.uz"


async def test_the_local_model_describes_a_synthetic_defacement():
    provider = OllamaVision(
        os.environ.get("SENTINEL_REGIONAL_LLM_URL") or "http://127.0.0.1:11434",
        os.environ.get("SENTINEL_REGIONAL_LLM_MODEL") or "qwen3.5:9b",
        timeout=300,
    )
    try:
        result = await provider.describe(images.text_image(OCR.splitlines(), size=(900, 200)))
    finally:
        await provider.aclose()

    validated = post_validate(result.output, OCR, Matcher(seed_term_specs()))
    assert validated.image_kind in ("defacement", "screenshot_leak_claim", "other")
    assert set(validated.visible_domains) <= {"portal.example.uz"}
    assert result.prompt_tokens > 0
