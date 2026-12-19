# SOCMind AI Phase 3.6 — Viva Guide, Demo Script & Examiner Q&A

## 1. Architecture Diagram (Phase 3.6)

```mermaid
flowchart LR
    U[Analyst Browser\nHTTPS :8444] --> GW[Caddy 2.8 Gateway\nLocal Root CA]
    GW --> WEB[Next.js App Router\n/investigation /benchmarks\n/monitoring /threat-map /copilot]
    GW --> API[FastAPI Service\n__Host-socmind-p36 · CSRF · RBAC]
    API --> PG[(PostgreSQL 16\n50k live + 43 demo rows\nsocmind_app least-priv)]
    API --> GEO[Local DBIP-Country-Lite\nMMDB Read-Only]
    API --> COP[Evidence-First Copilot\nRules explanation · Opaque IDs\nOff-txn · SSRF-guarded]
    W1[Worker 1] --> PG
    W2[Worker 2] --> PG
    SRC[Authorized Sources /\nSynthetic Demo / CSV] -->|X-Ingest-Key| GW
```

---

## 2. Five-Minute University Demo Script (`https://localhost:8444/`)

1. **Preflight & Honest Health (`0:30`):** Open `https://localhost:8444/` (accepting the local lab certificate warning manually if not trusted for the session) → sign in with `p36_admin` → click **System Health** in the sidebar footer to show PostgreSQL ready, `Local GeoIP MMDB` (`DBIP-Country-Lite`), `Copilot Provider: Rules explanation`, and admin-only `API Instance` (`p36-api:<pid>`).
2. **Overview & Exact `demo.csv` Parity (`0:45`):** Show **Demo Mode** active, **43** events → **4** alerts with exact risk scores **`100, 85, 55, 45`**. Emphasize these are computed deterministically by `R1`, `R2`, and `R3` — never hardcoded.
3. **Phase 3.6 Investigation Walkthrough (`1:30`):** Open **`/investigation`** → defaults to the **`85`**-point Payroll alert.
   - Click event dots along the **Sign-in sequence** (`5` failures over `80s`, `1` success `18s` later).
   - Point out the risk breakdown: `75 (R3) + 10 (critical asset) = 85` (`R1` not double-counted).
   - Switch to **Hinglish** + **Beginner** mode (`Kya hua?`, `Score 85 kyun?`, `Ab kya karein?`, `Kya confirm nahi hai`) and click **Query backend Copilot** — point out the honest **`Rules explanation`** label (no fake LLM claim).
4. **Live Monitoring & Mode Isolation (`1:00`):** Switch to **Live Mode** on **`/monitoring`** to show the `50,000` ingested live events and `255` live alerts separated completely from `demo.csv`. Toggle **Pause** → **Resume** and point out the UTC freshness timestamp and bounded 200-row browser buffer.
5. **Benchmarks & Honest Engineering Limits (`1:15`):** Open **`/benchmarks`** to explain the `2,180` warmup + `8,660` sustained = `10,840` Phase 3.5 reconciliation, show the `51.61–203.52 ms` P95 read latencies measured on `50,000` live PostgreSQL 16 rows, and clearly state which gates are **BLOCKED** (Ollama local LLM) or **UNVERIFIED** (full 110 EPS paced load due to host disk limit).

---

## 3. One-Minute Hinglish Explanation (85-Point Payroll Alert)

> "Sir, yeh **Payroll** ka **85-point** alert demo dataset ke real login sequence se generate hua hai. Isme ek hi account par **80 seconds** ke andar **5 failed login attempts** hue, aur uske sirf **18 seconds** baad usi account par **1 successful login** record hua. Isliye **R3** (*success after repeated failures*) aur **R1** (*repeated failures*) dono match hue. Risk scoring mein **double-counting avoid** ki jaati hai — strongest rule **R3** base score **75** deta hai, aur **Payroll** critical asset hone se **+10** add hota hai, total **75 + 10 = 85**. Yeh score review priority batata hai, confirmed account takeover nahi — legitimate user ka password retry bhi possible hai. Isliye analyst pehle account owner aur MFA logs check karega, aur Copilot read-only rehta hai aur honestly **Rules explanation** show karta hai kyunki local Ollama model disk/RAM limit ki wajah se disabled hai."

---

## 4. Ten Examiner Q&As

1. **Why isn't `R1 + R3` scored as `45 + 75 = 120`?**
   The strongest matched rule sets the base score (`R3 = 75`), preventing overlapping rules from double-counting the same failed-login evidence. Asset criticality adds `+10` → `85`.
2. **Does risk score `85` mean 85% probability of compromise?**
   No. Risk points are a deterministic triage priority index (`0–100`), not a calibrated probability. Login events alone cannot prove unauthorized access.
3. **Why does the browser show a TLS privacy warning on `https://localhost:8444/`?**
   Caddy issues certificates from an internal local ECC root CA that Windows does not trust by default. OpenSSL verifies the chain cleanly (`Verify return code: 0 (ok)`). We never auto-install root certs silently.
4. **Is the AI Copilot calling ChatGPT or Ollama right now?**
   No. `AI_ENABLED=false` and `AI_ALLOW_EXTERNAL_DATA=false` by default, and Ollama is skipped due to disk/RAM constraints. The UI explicitly labels output as **`Rules explanation`** rather than LLM output.
5. **How do you prevent prompt injection and data leakage if a local/external model is enabled?**
   Three defenses: (a) opaque IDs (`A1`, `E1..E12`) + `_redact_for_model()` strip IPs, usernames, and notes before **every** model call; (b) `INJECTION_PATTERN` strips instruction-like strings and `_NoRedirectHandler` + `AI_ALLOWED_HOSTS` block SSRF redirects; (c) `_validate_llm_commentary()` rejects invented UUIDs, bad risk math, or certainty claims.
6. **Why release the database transaction before calling the AI model?**
   Holding a SQLAlchemy transaction open during a 5–20 s model call starves the PostgreSQL connection pool and hurts concurrent alerts/monitoring reads. Splitting into `prepare` → `execute` (no DB txn) → `finalize` keeps pool pressure low.
7. **How is the audit trail tamper-resistant?**
   The API and workers connect as the least-privilege PostgreSQL role `socmind_app`, which is explicitly denied `UPDATE` and `DELETE` on `audit_log` (verified during `pg_verify_p36.sh`).
8. **How do you keep synthetic demo data from contaminating real investigations?**
   Every event, alert, incident, and source carries a `data_mode` (`demo` or `live`). API queries, SSE streams, Threat Map aggregates, and Copilot retrieval scope strictly by `data_mode`.
9. **Why did Phase 3.5 report both `10,840` and `8,660` events?**
   `2,180` warmup events (`30 s`) plus `8,660` measured sustained events (`300.08 s`) = `10,840` total rows committed in PostgreSQL (`0` drops). Each of 2 SSE clients matched `8,660` sustained events (`17,320` timing samples).
10. **What are the honest engineering limits of your current prototype?**
    Host hardware has `4C/4T` (`2` WSL2 vCPUs), `7.88 GB` RAM, and constrained `C:` disk (`0.23 GB` free during concurrent stacks), so real Ollama inference is `BLOCKED`, `100k` reload stopped safely at `50k`, sustained `110 EPS` & Phase 3.6 live Playwright screenshots are `NOT RUN`, and `SlidingWindowLimiter` is still in-memory per API process.
