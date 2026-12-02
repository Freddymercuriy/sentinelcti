"""``ImageRef``: an image URL found next to a report (never the image itself).

Connectors put these in ``ReportObservation.media``; the report sink keeps the fetchable ones on the item
(``regional_items.media_urls``) while media analysis is on. This module imports nothing, so connectors can use it
without pulling in the media worker's code.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ImageRef:
    url: str
