# SOCMind AI Phase 3.8 — Gemini Integration Architecture

## 1. Separation of Responsibilities

| Component | Responsibility |
| :--- | :--- |
| **Detection engine** | Groups events, evaluates `R1`–`R3`, calculates risk scores (`0–100`), links evidence. |
| **Optional ML ranker** | Separately configured, SHA-256 verified artifact; disabled for rules-only Gemini demos. |
| **SOCMind backend (`FastAPI`)** | Authenticates, enforces CSRF/RBAC/provenance, computes `F1`–`F4` locally, mints single-use preview tokens, reserves budget atomically, releases DB transaction before awaiting Google, validates responses, logs safe metadata only. |
| **Google Gemini (`gemini-3.1-flash-lite`)** | Selects one defensible follow-up check from the allowed list and phrases one short neutral question in English or Hinglish using only the minimized synthetic summary. |
| **Analyst** | Inspects local records and decides to claim, add a note, escalate, or resolve through existing UI controls. |

---

## 2. Request Flow & Trust Boundaries

```mermaid
flowchart TD
    UI[Investigation UI\nAsk Gemini / Explain locally] -->|POST /api/v1/copilot/preview| PV[Authorize + Provenance SHA-256\n+ Compute F1-F4 + Single-Use Token]
    PV -->|0 cloud calls| DLG[Consent Preview Modal\nExact JSON + Quota Notice]
    DLG -->|Send synthetic summary| ASK[POST /api/v1/copilot/ask]
    ASK --> CHK{Eligible + Token Valid\n+ Budget Reserved?}
    CHK -->|No| LOC[Local Rules Explanation]
    CHK -->|Yes| REL[db.commit Release DB Txn]
    REL --> AD[gemini_adapter.py\nAsync httpx POST /v1beta/interactions\nstore=false, no redirects, 3s/15s]
    AD --> VAL{Strict Pydantic + Grounding\n+ Question Safety + Re-auth}
    VAL -->|Pass| OK[Gemini · checked suggestion\n+ SOCMind Local Facts]
    VAL -->|Fail / Error| FB[Rules fallback · reason_code]
    VAL -->|Access revoked| DISC[403 Discard Response]
```

---

## 3. Data Minimization Allowlist

Only these fields may be serialized to Google Gemini:
- `intent` (`explain_alert` | `why_score` | `next_check`)
- `language` (`en` | `hinglish`)
- `level` (`beginner` | `analyst`)
- `allowed_checks` (computed locally from matched rules)
- `facts`:
  - `F1`: `{ failures, failed_accounts, group_failure_span_s }`
  - `F2`: `{ success_after_r1, seconds_from_first_matching_r1_to_success }`
  - `F3`: `{ rules }`
  - `F4`: `{ base, breadth, critical_asset, volume, score }`

**Strictly excluded (never leave the laptop):** IP addresses, country coordinates, raw timestamps, asset names, account handles, source/DB/case IDs, raw logs, analyst notes, free-form questions, conversation history, API keys, and test-oracle labels.

---

## 4. Wire Contract (`Interactions API v1beta`)

- **Method & URL:** `POST https://generativelanguage.googleapis.com/v1beta/interactions` (hardcoded, no client overrides, `follow_redirects=False`, `verify=True`).
- **Headers:** `Content-Type: application/json`, `Api-Revision: 2026-05-20`, backend-only `x-goog-api-key`.
- **Payload:** `model: "gemini-3.1-flash-lite"`, `store: false`, `generation_config.max_output_tokens: 512`, `response_format: { type: "text", mime_type: "application/json", schema: RESPONSE_JSON_SCHEMA }`.
- **Limits:** `3s` connect timeout, `15s` total deadline, `8 KiB` max request, `128 KiB` max response, `1` concurrent in-flight request, **zero automatic retries**, 3-failure / `60s` circuit breaker.

---

## 5. Response Validation & Provenance

- Rejects oversized envelopes, duplicate JSON keys, non-finite numbers, incomplete interactions, unexpected tool calls, empty output, unknown/extra fields, wrong `focus`, disallowed `check`, `assessment != "needs_review"`, duplicate/missing required `evidence_refs` (`verify_signin` & `review_verification` require `F2`), `F2` when `success_after_r1` is `false`, multiline/non-question/over-160-char questions, URLs/HTML/code/IPs/UUIDs/secrets/imperatives, and invented numbers not present in `F1`–`F4`.
- **Provenance enforcement:** Only server-verified SHA-256 digests of built-in immutable `demo.csv` (`51ea5b32...`) and `demo.json` (`fb1cd43b...`) in `imports` qualify for cloud requests. Live alerts, ML-hybrid alerts, and renamed/arbitrary uploads stay strictly local (`local_analysis_only`).
- **No DB migration required:** Existing `imports.digest`, `alerts`, `ai_usage`, and `audit_log` tables satisfy persistence without altering schema or grants.
