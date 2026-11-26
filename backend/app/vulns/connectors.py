"""Feed plug-ins of ``app.vulns`` (imported by ``app.feeds.base.load_plugins``): the CISA KEV and NVD
connectors and the ``vulnerability`` sink."""

from __future__ import annotations

from app.feeds.base import register_connector, register_sink
from app.vulns.kev import CisaKevConnector
from app.vulns.nvd import NvdConnector
from app.vulns.sink import vulnerability_sink

register_connector(CisaKevConnector)
register_connector(NvdConnector)
register_sink("vulnerability")(vulnerability_sink)

__all__ = ["CisaKevConnector", "NvdConnector", "vulnerability_sink"]
