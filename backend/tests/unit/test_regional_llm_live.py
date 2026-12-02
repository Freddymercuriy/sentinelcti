"""One live call to the local model (deselected by default; run with ``-m live``).

    cd backend && uv run pytest tests/unit/test_regional_llm_live.py -m live -p no:cacheprovider

Uses ``SENTINEL_REGIONAL_LLM_URL`` (default ``http://127.0.0.1:11434``) and ``SENTINEL_REGIONAL_LLM_MODEL``
(default ``qwen3.5:9b``). Synthetic input only. The broader labelled evaluation is scripts/regional_llm_eval.py.
"""

import os

import pytest

from app.regional.dictionary import Matcher
from app.regional.llm.base import ClassifyInput
from app.regional.llm.ollama import OllamaProvider
from app.regional.llm.validate import post_validate
from app.regional.seeds import seed_term_specs

pytestmark = pytest.mark.live


async def test_the_local_model_classifies_a_synthetic_report():
    provider = OllamaProvider(
        os.environ.get("SENTINEL_REGIONAL_LLM_URL") or "http://127.0.0.1:11434",
        os.environ.get("SENTINEL_REGIONAL_LLM_MODEL") or "qwen3.5:9b",
    )
    try:
        health = await provider.health()
        if not (health.reachable and health.model_present):
            pytest.skip(f"local model unavailable: {health.error}")
        inp = ClassifyInput(
            title="Toshkentda bank mijozlariga qarshi fishing hujumi",
            text="Soxta SMS xabarlar orqali mijozlardan karta ma'lumotlari so'ralmoqda.",
            source_type="news",
            language="uz",
            countries=("UZ",),
        )
        result = await provider.classify(inp)
    finally:
        await provider.aclose()

    validated = post_validate(result.output, inp, Matcher(seed_term_specs()))
    assert validated.relevant and validated.countries == ["UZ"]
    assert validated.category == "phishing_fraud"
    assert result.prompt_tokens and result.output_tokens
