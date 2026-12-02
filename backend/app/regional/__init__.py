"""Module 8: Central Asia threat feed (published threat information about UZ, KZ, KG, TJ and TM).

Stage 1 (foundation): source registry and candidates, the region dictionary and matcher, masked item storage
(the ``report`` sink), module settings and the RIPE IP->country parser.
Stage 2 (ingest): the ``rss``, ``html``, ``gdelt`` and ``ransomwarelive`` connectors behind ``fetch`` (host
pinning), the ``pipeline`` (region filter, rules, clustering into incidents, asset matches) and the local ``llm``
step. Guardrails: passive reading of published sources from the admin-approved registry only; PII is masked
(``app.core.redact``) before anything is stored; the LLM sees stored, masked text only, and Telegram content never
reaches any LLM without the recorded legal basis.
"""
