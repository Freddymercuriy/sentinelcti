"""The Telegram gate: content from Telegram connectors never reaches any LLM unless the owner allowed it.

Allowed only when ``regional_settings.llm.telegram_content_allowed`` is true **and** ``telegram_legal_ref`` is set
(the settings API requires a legal reference to turn the flag on and audits the change). This applies to every
provider, local ones included, until the lawyer's review is recorded.
"""

from __future__ import annotations

from typing import Any

TELEGRAM_GATE_NOTE = "telegram_gate"  # regional_items.classify_note of a Telegram item the gate kept from the LLM
TELEGRAM_CONNECTORS = frozenset({"telegram_web", "telegram_mtproto"})


def telegram_allowed(connector: str, llm_settings: dict[str, Any]) -> bool:
    if connector not in TELEGRAM_CONNECTORS:
        return True
    return llm_settings.get("telegram_content_allowed") is True and bool(llm_settings.get("telegram_legal_ref"))
