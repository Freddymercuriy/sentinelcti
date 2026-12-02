"""The LLM gates: content of some connectors never reaches a model.

* **Onion** (stage 6): content read from onion leak sites never goes to any LLM, local or external. There is no
  setting, flag or legal reference that opens this gate (``ONION_CONNECTORS``): such items are classified by the
  rules only, and an image linked to an onion item is never described by the vision model either.
* **Telegram**: content from Telegram connectors reaches an LLM only when the owner allowed it:
  ``regional_settings.llm.telegram_content_allowed`` is true **and** ``telegram_legal_ref`` is set (the settings
  API requires a legal reference to turn the flag on and audits the change). This applies to every provider, local
  ones included, until the lawyer's review is recorded.

``llm_gate`` returns the reason code stored in ``regional_items.classify_note`` (or the media note), or ``None``
when the content may go to the model. Callers check it before any health check, cache lookup or call.
"""

from __future__ import annotations

from typing import Any

TELEGRAM_GATE_NOTE = "telegram_gate"  # regional_items.classify_note of a Telegram item the gate kept from the LLM
TELEGRAM_CONNECTORS = frozenset({"telegram_web", "telegram_mtproto"})
ONION_GATE_NOTE = "onion_gate"  # regional_items.classify_note of an onion item (always: there is no override)
ONION_CONNECTORS = frozenset({"onion"})


def telegram_allowed(connector: str, llm_settings: dict[str, Any]) -> bool:
    if connector not in TELEGRAM_CONNECTORS:
        return True
    return llm_settings.get("telegram_content_allowed") is True and bool(llm_settings.get("telegram_legal_ref"))


def llm_gate(connector: str, llm_settings: dict[str, Any]) -> str | None:
    """The note of the gate that keeps ``connector``'s content from every LLM, or ``None`` when it may go.

    The onion gate does not read ``llm_settings`` at all: no setting can open it.
    """
    if connector in ONION_CONNECTORS:
        return ONION_GATE_NOTE
    if not telegram_allowed(connector, llm_settings):
        return TELEGRAM_GATE_NOTE
    return None
