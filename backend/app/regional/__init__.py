"""Module 8: Central Asia threat feed (published threat information about UZ, KZ, KG, TJ and TM).

Stage 1 (foundation): source registry and candidates, the region dictionary and matcher, masked item storage
(the ``report`` sink), module settings and the RIPE IP->country parser. No collectors are registered yet.
Guardrails: passive reading of published sources from the admin-approved registry only; PII is masked
(``app.core.redact``) before anything is stored; Telegram content is never sent to an external LLM.
"""
