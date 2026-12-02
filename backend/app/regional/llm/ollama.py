"""Ollama provider (primary). Facts verified on the host on 2026-12-02 with Ollama 0.40.15 and ``qwen3.5:9b``:

* ``POST {base}/api/chat`` with ``{"model", "stream": false, "think": false, "format": <JSON schema>,
  "options": {"temperature": 0}, "keep_alive": "10m", "messages": [system, user]}``; the answer is the JSON string in
  ``message.content``; token counts are ``prompt_eval_count`` and ``eval_count``;
* a cold load takes about 50 s and a warm call about 2 s (timeout: ``SENTINEL_REGIONAL_LLM_TIMEOUT_SECONDS``, 180);
* ``GET {base}/api/tags`` lists the local models (``models[].name``/``model``); ``GET {base}/api/version``.

API reference: https://github.com/ollama/ollama/blob/main/docs/api.md

The base URL is operator configuration (``SENTINEL_REGIONAL_LLM_URL``), not user input, so the private-address
SSRF block does not apply (it normally points at ``host.docker.internal``); it must still be http(s) without
user-info, path, query or fragment, and only the three fixed paths above are called. Proxy variables from the
environment are ignored (``trust_env=False``): the model host is never reached through the egress proxy. Errors
carry short codes, never response bodies.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import ValidationError

from app.regional.llm.base import (
    ClassifyInput,
    ClassifyOutput,
    ClassifyResult,
    InvalidOutput,
    ProviderHealth,
    ProviderTimeout,
    ProviderUnavailable,
    Refused,
)
from app.regional.llm.prompts import OUTPUT_SCHEMA, SYSTEM_PROMPT, user_message

KEEP_ALIVE = "10m"
HEALTH_TIMEOUT_SECONDS = 10.0


def check_base_url(url: str) -> str:
    """``scheme://host[:port]`` of an operator-configured Ollama URL; ``ValueError`` for anything else."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("the LLM URL must be an http(s) URL with a host")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError("the LLM URL must not carry user-info, a path, a query or a fragment")
    return f"{parts.scheme}://{parts.netloc}"


class OllamaProvider:
    name = "ollama"

    def __init__(
        self, base_url: str, model: str, *, timeout: float = 180.0, client: httpx.AsyncClient | None = None
    ) -> None:
        self.base = check_base_url(base_url)
        self.model = model
        self.timeout = timeout
        self._client = client or httpx.AsyncClient(trust_env=False, follow_redirects=False)
        self._owns_client = client is None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def request_body(self, inp: ClassifyInput) -> dict[str, Any]:
        return {
            "model": self.model,
            "stream": False,
            "think": False,
            "format": OUTPUT_SCHEMA,
            "options": {"temperature": 0},
            "keep_alive": KEEP_ALIVE,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message(inp)},
            ],
        }

    async def classify(self, inp: ClassifyInput) -> ClassifyResult:
        try:
            response = await self._client.post(
                f"{self.base}/api/chat", json=self.request_body(inp), timeout=self.timeout
            )
        except httpx.TimeoutException:
            raise ProviderTimeout("the model did not answer in time") from None
        except httpx.HTTPError:
            raise ProviderUnavailable("the model host is unreachable") from None
        if response.status_code in (401, 403):
            raise Refused(f"the model host refused the call (HTTP {response.status_code})")
        if response.status_code != 200:
            raise ProviderUnavailable(f"the model host answered HTTP {response.status_code}")
        try:
            data = response.json()
            content = data["message"]["content"]
            if data.get("done_reason") not in (None, "stop"):
                raise InvalidOutput("the model stopped before finishing its answer")
            output = ClassifyOutput.model_validate(json.loads(content))
        except InvalidOutput:
            raise
        except (ValueError, KeyError, TypeError, ValidationError):
            raise InvalidOutput("the model answer is not a valid classification object") from None
        return ClassifyResult(
            output=output,
            model=self.model,
            prompt_tokens=_count(data.get("prompt_eval_count")),
            output_tokens=_count(data.get("eval_count")),
        )

    async def health(self) -> ProviderHealth:
        try:
            tags = await self._client.get(f"{self.base}/api/tags", timeout=HEALTH_TIMEOUT_SECONDS)
            version = await self._client.get(f"{self.base}/api/version", timeout=HEALTH_TIMEOUT_SECONDS)
        except httpx.HTTPError:
            return ProviderHealth(reachable=False, model_present=False, error="unreachable")
        if tags.status_code != 200:
            return ProviderHealth(reachable=False, model_present=False, error=f"http_{tags.status_code}")
        try:
            models = tags.json().get("models") or []
            names = {str(m.get(k)) for m in models if isinstance(m, dict) for k in ("name", "model") if m.get(k)}
        except (ValueError, AttributeError):
            return ProviderHealth(reachable=True, model_present=False, error="bad_tags")
        try:
            found = version.json().get("version") if version.status_code == 200 else None
        except (ValueError, AttributeError):
            found = None
        return ProviderHealth(
            reachable=True,
            model_present=self.model in names,
            version=str(found)[:32] if found else None,
            error=None if self.model in names else "model_missing",
        )


def _count(value: Any) -> int:
    return value if isinstance(value, int) and value >= 0 else 0
