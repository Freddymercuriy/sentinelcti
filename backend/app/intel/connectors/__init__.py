"""IOC feed connectors. ``app.feeds.base.load_plugins()`` imports this package, which registers the
``indicator`` sink and every connector (URLhaus, MalwareBazaar, ThreatFox, OTX, MISP).

Integration secrets: urlhaus/malwarebazaar/threatfox use the ``abusech`` integration, otx uses ``otx`` and misp
uses ``misp`` (whose non-secret config holds ``base_url``, ``allow_tlp_red``, ``page_size``, ``max_pages``).
"""

from app.intel import sink
from app.intel.connectors import malwarebazaar, misp, otx, threatfox, urlhaus

INTEGRATION_NAMES = {
    "urlhaus": "abusech",
    "malwarebazaar": "abusech",
    "threatfox": "abusech",
    "otx": "otx",
    "misp": "misp",
}

__all__ = ["INTEGRATION_NAMES", "malwarebazaar", "misp", "otx", "sink", "threatfox", "urlhaus"]
