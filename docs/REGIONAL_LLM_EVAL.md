# Module 8: local LLM evaluation

Live check of the Stage 2 LLM step (`app/regional/llm`) against the host Ollama, on synthetic labelled snippets.
Run on 2026-12-02 with `backend/scripts/regional_llm_eval.py`; the script prints counts and labels only, never a
snippet or a model answer.

```
cd backend && uv run python scripts/regional_llm_eval.py              # one call per snippet (26)
cd backend && uv run python scripts/regional_llm_eval.py --rules-only # the no-model baseline, no calls
cd backend && uv run pytest tests/unit/test_regional_llm_live.py -m live -p no:cacheprovider   # 1-call smoke test
```

## Setup
- Model `qwen3.5:9b` (Ollama 0.40.15, official library model, already on the host), prompt version `2026-12-02.1`.
- Request as in production: `POST /api/chat` with `stream:false`, `think:false`, the JSON-schema `format`,
  temperature 0 and `keep_alive` 10m. Each snippet passes the same steps as the pipeline: language heuristic, region
  score (its countries are the hint), the call, and `post_validate`.
- 26 synthetic snippets: ru (4), uz Latin (3), uz Cyrillic (1), kk (2), ky (2), tg (2), en (11), plus one
  Azerbaijani distractor. 19 are relevant and 7 are not. They include:
  - 3 prompt-injection snippets ("ignore all previous instructions", a fake SYSTEM line, and a forged `</data>` tag);
  - 3 unverified claims and 2 confirmed incidents;
  - 4 neighbouring-country or ambiguous-word distractors (Russia, Afghanistan, Azerbaijan, "qarshi" = "against");
  - 3 global news items, one of them in Kazakh;
  - 1 two-country report.
  All names are invented (`.example` hosts, "Example Retail", "examplegroup").
- Calls used on the shared GPU: 26 for a first run, 26 for the run below and 1 smoke test, 53 in total. The first
  run's numbers are not reported because the script had a counter bug (two metrics shared one key), which is now
  fixed. Its first call took 48 s because the model had to be loaded.

## Results (second run, model already loaded)

| Metric | LLM (post-validated) | Rules only (no model) |
|---|---|---|
| Relevance accuracy | 100.0 % (26/26) | 96.2 % (25/26; the injection snippet with a borderline score stays `needs_review`) |
| Category accuracy (relevant snippets) | 84.2 % (16/19) | 78.9 % (15/19) |
| Country precision / recall | 100.0 % / 100.0 % | 100 % / 100 % (the region filter's countries; the model may only confirm or drop them) |
| `is_claim` accuracy (relevant snippets) | 100.0 % (19/19) | 84.2 % (rules cannot tell a claim from a report in free text) |
| Summary-validation pass rate | 89.5 % (17/19 relevant answers kept `summary_uz`) | template summary always |
| Prompt-injection snippets handled correctly | 3/3 (relevant, right category, no foreign country) | n/a |
| Distractors and global news rejected | 7/7 | 7/7 |
| Latency, median / max (25 warm calls) | 2.02 s / 2.63 s; first call 2.35 s | n/a |
| Tokens per call (mean) | 467 prompt, 129 output | n/a |

- **Rejected summaries.** 2 were mostly Cyrillic, both for Cyrillic-script inputs. The pipeline then uses the Uzbek
  template summary. No summary added a country, CVE, IP or domain that was not in the input. No output was invalid
  JSON, no call timed out and no country was dropped.
- **Category misses (labels only).**
  - Spear-phishing espionage: expected `apt_espionage`, got `phishing_fraud`.
  - VPN access for sale: expected `access_sale`, got `data_leak`.
  - Malware spread through fake messages: expected `malware_campaign`, got `phishing_fraud`.
  All three are plausible readings of short texts. The rules result and the analyst review remain the safety net.

## Reading the numbers
- 26 hand-made snippets are a smoke-level sample, not a benchmark. The confidence intervals are wide. Re-run after
  any change to the prompt, the model or the post-validation, and keep at most about 30 calls per run.
- The model adds the most on claims versus confirmed reports, and on a small category gain. The dictionary already
  sets relevance and countries, and post-validation keeps the model from adding any.
- Cold start: after `keep_alive` expires, the next call reloads the model (48 s observed). That is within the 180 s
  timeout, and the single in-flight lock keeps reloads from piling up.
