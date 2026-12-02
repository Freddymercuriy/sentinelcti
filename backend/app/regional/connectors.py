"""Module 8 feed plugins. ``app.feeds.base.load_plugins()`` imports this module, which registers the ``report``
sink. Stage 1 registers no regional connector: sources can be registered and approved, but enabling one answers
``409 connector_unavailable`` until its connector ships (stage 2+).
"""

from app.regional import sink

__all__ = ["sink"]
