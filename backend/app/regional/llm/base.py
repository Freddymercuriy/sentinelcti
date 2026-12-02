"""Provider protocol, input/output types and typed errors of the Module 8 LLM layer."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

MAX_INPUT_CHARS = 4000
MAX_SUMMARY_CHARS = 600

Country = Literal["UZ", "KZ", "KG", "TJ", "TM"]
Category = Literal[
    "ransomware",
    "data_leak",
    "phishing_fraud",
    "ddos_hacktivism",
    "defacement",
    "apt_espionage",
    "malware_campaign",
    "vulnerability",
    "access_sale",
    "other",
]
Severity = Literal["critical", "high", "medium", "low", "info"]
Sector = Literal[
    "government",
    "banking",
    "payments",
    "telecom",
    "energy",
    "healthcare",
    "education",
    "transport",
    "manufacturing",
    "retail",
    "it",
    "media",
    "other",
]


class ProviderError(Exception):
    """Base of the typed provider errors; ``code`` is a short reason recorded instead of any text."""

    code = "llm_error"


class ProviderUnavailable(ProviderError):
    code = "llm_unavailable"


class ProviderTimeout(ProviderUnavailable):
    code = "llm_timeout"


class InvalidOutput(ProviderError):
    code = "llm_invalid_output"


class Refused(ProviderError):
    code = "llm_refused"


@dataclass(frozen=True)
class ClassifyInput:
    """What a provider may see: masked title and snippet (stored text only), truncated, plus hints."""

    title: str
    text: str
    source_type: str
    language: str | None = None
    countries: tuple[str, ...] = ()

    def truncated(self) -> ClassifyInput:
        title = self.title[:500]
        room = max(0, MAX_INPUT_CHARS - len(title))
        return ClassifyInput(title, self.text[:room], self.source_type, self.language, tuple(self.countries))

    def fingerprint_text(self) -> str:
        """The exact input of a call, for the cache key."""
        inp = self.truncated()
        return "\x1f".join([inp.title, inp.text, inp.source_type, inp.language or "", ",".join(inp.countries)])


class ClassifyOutput(BaseModel):
    """The JSON object a model must return (``prompts.OUTPUT_SCHEMA`` is the same shape for Ollama)."""

    model_config = ConfigDict(extra="forbid")

    relevant: bool
    countries: list[Country] = Field(max_length=10)
    category: Category
    severity: Severity
    is_claim: bool
    confidence: int = Field(ge=0, le=100)
    sectors: list[Sector] = Field(max_length=20)
    summary_uz: str = Field(max_length=4000)  # the 600-character limit is a post-validation rule


@dataclass(frozen=True)
class ClassifyResult:
    output: ClassifyOutput
    model: str
    prompt_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class ProviderHealth:
    reachable: bool
    model_present: bool
    version: str | None = None
    error: str | None = None  # a short code, never a response body


class LLMProvider(Protocol):
    name: str
    model: str

    async def classify(self, inp: ClassifyInput) -> ClassifyResult: ...

    async def health(self) -> ProviderHealth: ...
