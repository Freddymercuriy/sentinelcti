"""Module 2 (breach exposure) test helpers: recorded-style HIBP payloads and row factories."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "exposure"
HIBP = "https://haveibeenpwned.com/api/v3"
HIBP_KEY = "0123456789abcdef0123456789abcdef"


def load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text())


def catalog_entry(name: str) -> dict[str, Any]:
    return next(b for b in load_fixture("hibp_breaches.json") if b["Name"] == name)
