"""Deterministic provider for tests (never used in production code paths)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from app.regional.llm.base import (
    ClassifyInput,
    ClassifyOutput,
    ClassifyResult,
    ProviderError,
    ProviderHealth,
)

Responder = Callable[[ClassifyInput], ClassifyOutput]


def default_output(inp: ClassifyInput) -> ClassifyOutput:
    """Relevant when keyword matching found a country; echoes those countries; a neutral Uzbek summary."""
    text = f"{inp.title} {inp.text}".lower()
    category = "ransomware" if "ransomware" in text else "phishing_fraud" if "phishing" in text else "other"
    return ClassifyOutput(
        relevant=bool(inp.countries),
        countries=list(inp.countries),
        category=category,
        severity="medium",
        is_claim="claim" in text,
        confidence=70,
        sectors=[],
        summary_uz="Xabarda kiberxavfsizlik hodisasi haqida ma'lumot berilgan. Tafsilotlar manbada keltirilgan.",
    )


@dataclass
class FakeProvider:
    name: str = "ollama"
    model: str = "fake-model"
    respond: Responder = default_output
    error: ProviderError | None = None
    healthy: bool = True
    model_present: bool = True
    calls: list[ClassifyInput] = field(default_factory=list)

    async def classify(self, inp: ClassifyInput) -> ClassifyResult:
        self.calls.append(inp)
        if self.error is not None:
            raise self.error
        return ClassifyResult(output=self.respond(inp), model=self.model, prompt_tokens=100, output_tokens=40)

    async def health(self) -> ProviderHealth:
        return ProviderHealth(
            reachable=self.healthy,
            model_present=self.healthy and self.model_present,
            version="fake",
            error=None if self.healthy and self.model_present else "unavailable",
        )
