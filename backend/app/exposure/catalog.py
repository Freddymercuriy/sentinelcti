"""HIBP breach catalogue: sanitized descriptions and the ``breaches`` table upsert."""

from __future__ import annotations

import nh3

ALLOWED_TAGS = frozenset({"a", "b", "strong", "em", "i", "p", "br"})
ALLOWED_ATTRIBUTES = {"a": {"href", "title"}}
LINK_REL = "noopener noreferrer"


def sanitize_description(html: str | None) -> str | None:
    """HIBP descriptions are HTML: keep a small allowlist, absolute http(s) links only, rel=noopener."""
    if not html:
        return None
    return nh3.clean(
        html,
        tags=set(ALLOWED_TAGS),
        attributes={tag: set(attrs) for tag, attrs in ALLOWED_ATTRIBUTES.items()},
        url_schemes={"http", "https"},
        url_relative="deny",
        link_rel=LINK_REL,
    )
