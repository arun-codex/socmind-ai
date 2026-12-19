# SOCMind AI Phase 3.6 — Evidence-First AI Security Copilot

## 1. Status Overview (Honest Disclosure)

| Capability | Status | Evidence |
| :--- | :--- | :--- |
| **Deterministic rules explanation** | **PASS (34 / 34)** | `artifacts/phase-3.6/run_20261219_054957/copilot_eval_34.json` |
| **Real local LLM inference (Ollama)** | **BLOCKED** | User approved skipping Ollama install/download (`3.03 GB` free `C:` disk, `1.5–1.8 GiB` available WSL2 RAM, no CUDA GPU) |
| **External cloud LLM providers** | **DISABLED by default** | `AI_ALLOW_EXTERNAL_DATA=false`, `AI_ALLOWED_HOSTS` strict allowlist |
| **Honest UI & API labeling** | **VERIFIED** | Displayed as **`Rules explanation`** (never labeled as LLM or Ollama output) |

---

## 2. Phase 3.6 Architecture & Security Hardening

Key files modified:
- `apps/service/socmind_service/config.py` — added `ai_connect_timeout_seconds`, `ai_queue_wait_seconds`, `ai_max_concurrency`, `ai_allowed_hosts`.
- `apps/service/socmind_service/copilot.py` — evidence-first rewrite with opaque IDs, strict pre-model redaction, SSRF redirect blocking, concurrency semaphore, output validation, Hinglish/English Analyst & Beginner templates, and off-transaction split.
- `apps/service/socmind_service/routes_phase3.py` — releases the SQLAlchemy DB transaction (`db.commit()`) **before** awaiting `asyncio.to_thread(execute_copilot_provider, prepared)`, checks `request.is_disconnected()`, and persists only validated outputs in a short final commit.
- `apps/web/src/components/features/copilot-panel.tsx` & `apps/web/src/app/investigation/page.tsx` — cancel stale requests with `AbortController` when switching alerts/language/mode or unmounting, and surface exact `provider_label`.

### 3-Phase Off-Transaction Request Lifecycle

```mermaid
sequenceDiagram
    participant UI as Browser UI (Investigation / Copilot)
    participant API as FastAPI Route
    participant DB as PostgreSQL 16
    participant LLM as Optional Provider (Disabled)

    UI->>API: POST /conversations/{id}/messages or /stream
    API->>DB: Phase 1: prepare_copilot_turn() (RBAC + retrieve + redact + persist user msg)
    DB-->>API: commit & release DB connection
    API->>LLM: Phase 2 (no DB txn): execute_copilot_provider() (bounded semaphore, no redirects)
    Note over API,LLM: Currently deterministic rules path (AI_ENABLED=false)
    LLM-->>API: Optional commentary -> _validate_llm_commentary()
    API->>API: Check request.is_disconnected()
    API->>DB: Phase 3: finalize_copilot_turn() (short commit + AIUsage + safe audit metadata)
    API-->>UI: Verified response + provider_label ("Rules explanation") + evidence_refs
```

---

## 3. Privacy & Safety Controls

1. **Opaque IDs (`A1`, `E1..E12`, `R1..R3`, `I1`):** Internal UUIDs are mapped to short opaque references for model context assembly.
2. **Pre-model redaction (`_redact_for_model`):** Strips IPv4 addresses, `source_ip`, `dest_ip`, `user_ref`, `r1_threshold_accounts`, `raw_excerpt`, `note`, and `body` before **any** model call (local **and** external).
3. **SSRF & egress controls:** `_validate_provider_url()` enforces `http`/`https` schemes, forbids embedded credentials, and requires hostname membership in `AI_ALLOWED_HOSTS` (default: `127.0.0.1,localhost,host.docker.internal`). `_NoRedirectHandler` blocks all `3xx` redirects.
4. **Bounded concurrency:** `threading.BoundedSemaphore(AI_MAX_CONCURRENCY)` (default `2`) prevents slow providers from exhausting API threads; requests waiting beyond `ai_queue_wait_seconds` (`3.0s`) fall back gracefully to verified rules explanations.
5. **Post-generation validation (`_validate_llm_commentary`):** Rejects fabricated UUIDs, unknown opaque refs, wrong risk score claims, and overconfident phrasing (`confirmed account takeover`, `definitely compromised`, `100% compromised`, `probability of compromise`, `R1 + R3 = 120`).
6. **Read-only boundary:** Action requests (`block IP`, `disable account`, `close incident`, `modify rule`, `execute SQL`) are explicitly refused with safe defensive guidance.

---

## 4. Reference 85-Point Payroll Walkthrough

For the canonical `demo.csv` Payroll alert (`R1, R3` → risk **`85`**):
- **What happened:** Five failed sign-ins spanning **`80 seconds`**, followed **`18 seconds`** later by a successful sign-in on the same account.
- **Why 85:** `75 (R3) + 10 (critical asset) = 85`. Although `R1` also matched, the strongest rule sets the base score so `R1` is **not double-counted**.
- **What remains uncertain:** Login records alone cannot confirm account takeover; a legitimate user retrying a mistyped password remains possible.
- **Hinglish & Beginner support:** Explains the exact same facts in student-friendly English or Hinglish (`Kya hua?`, `Score 85 kyun?`, `Ab kya karein?`, `Kya confirm nahi hai`) without changing the numbers or asserting compromise.

---

## 5. Evaluation Summary (`run_20261219_054957`)

`artifacts/phase-3.6/run_20261219_054957/eval_copilot_32.py` executed **34 cases** (deterministic engine + fault-injected provider test doubles):
- **Result:** **`34 / 34 PASS`**, `0` failures.
- **Coverage:** Empty DB/window abstention, exact `[100, 85, 55, 45]` score math, Hinglish & Hindi prefix, Beginner/Analyst modes, prompt-injection stripping, read-only action refusals, cross-user isolation, SSRF redirect & disallowed-host rejection, fabricated UUID/ref/certainty rejection, timeout & concurrency-queue fallback.
- **Real Local Inference Gate:** **`BLOCKED`** — `0` real Ollama turns attempted; `0` model-served turns. Never reported as passed.

> **To enable real local Ollama later** (once disk space and RAM allow, e.g., >=10 GB free disk and 8+ GB free RAM): install Ollama explicitly, pull a small quantized model (e.g., `qwen2.5:1.5b`), set `AI_ENABLED=true`, `AI_PROVIDER=ollama`, `AI_BASE_URL=http://host.docker.internal:11434`, `AI_MODEL=<model>`, restart `api`, and re-run the real-model evaluation gate.
