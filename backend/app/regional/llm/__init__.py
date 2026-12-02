"""Module 8 LLM layer: optional refinement of the deterministic classification by a *local* model.

The primary (and only) provider is Ollama on the operator's host, reached through ``ollama-proxy``
(``app.regional.llm.gateway``). Only stored, masked, truncated text is ever sent; Telegram content is gated
(``gate``); every result is post-validated (``validate``) and any failure falls back to the rules. Importing this
package has no side effects (the gateway runs from it without the rest of the application).
"""
