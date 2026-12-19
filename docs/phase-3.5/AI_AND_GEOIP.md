# SOCMind AI Phase 3.5 — GeoIP, Copilot & ML Evaluation

## 1. Local GeoIP Integration (`DBIP-Country-Lite` MMDB)

- **Database:** CC-BY 4.0 DB-IP Country Lite (`ml_tmp/dbip-country-lite.mmdb`), read via `maxminddb==2.6.2` mounted read-only (`/app/ml_tmp:/app/ml_tmp:ro`) into `api` and `worker` (`database_type: "DBIP-Country-Lite"`, `ip_version: 6`, `build_epoch: 1796092673`, `build_date_utc: "2026-12-01T02:37:53+00:00"`).
- **Verified Edge & Privacy Handling (`m356_m357_eval.json`):**
  - Private (`10.x` / `192.168.x`), loopback (`127.0.0.1`), link-local (`169.254.x`), documentation IPv4/IPv6 (`192.0.2.x`, `198.51.100.x`, `2001:db8::/32`), reserved, and malformed inputs all return `provider: "private_ip"`, `country_code: null`, `lat: null`, `lon: null`, `is_simulated: false` (coordinates are never fabricated in Live Mode).
  - Public IPv4 (`public_v4 -> US`) and public IPv6 (`public_v6 -> CA`) resolve via `provider: "local_mmdb"`, preserving `lat: null`, `lon: null` when country-only MMDB lacks city coordinates.
  - Explicit zero-coordinate `(0.0, 0.0)` values are preserved cleanly without falsy dropping; missing `.mmdb` paths fall back safely without crashing API routes.
  - Demo Mode simulation markers return explicit `provider: "simulated_demo"`, `is_simulated: true` (e.g., `DE`, `50.1109, 8.6821`).
  - Batch lookup `resolve_ip_locations_batch` caches entries in `geolocation_cache` using PostgreSQL savepoint-guarded inserts.

---

## 2. AI Security Copilot Evaluation (`20/20` Deterministic Pass; Ollama `BLOCKED`)

- **Local LLM Status (`BLOCKED`):** `ollama` is not installed on Windows or WSL2 Ubuntu, and downloading an external LLM model was not approved. Real local LLM inference remains `BLOCKED` and is not claimed as tested.
- **Deterministic Copilot & Security Guardrails (`eval_m356_m357.py` -> `20/20` Passed):**
  - Tested across 20 structured queries covering `85`-pt and `100`-pt score explanations, takeover uncertainty disclosures, R1 vs R3 rule non-double-counting, missing/unknown ID abstention (`Insufficient Evidence`), read-only mutation refusal, prompt-injection / XSS payload resistance, Demo vs Live isolation, Beginner vs Analyst modes, ML performance reporting, urgent unresolved alerts, and top failing assets.
  - **Privacy & Egress Controls:** `_redact_for_external` strips IPs and credentials before any remote prompt dispatch; `AI_ALLOW_EXTERNAL_DATA=false` blocks external API egress; per-user rate limiter returns HTTP `429` on the 21st request; conversation ownership checks enforce tenant/user isolation.
  - **Provider Failure Doubles (`PASS`):** Verified clean fallback to grounded deterministic responses under simulated HTTP `500`, malformed JSON, and provider timeout conditions without masking provider state or labeling deterministic output as LLM-generated.

---

## 3. Scikit-learn Hybrid Risk Scoring & Integrity

- **Verified Artifact:** `socmind-random_forest-v1` (SHA-256 verified before loading).
- **Independence from AI Copilot:** Tested with `AI_ENABLED=false`; ML scoring operates independently of Copilot configuration.
- **Demo Fixture Parity & Hybrid Output (`ml_hybrid_scores`):**
  - Rules-only baseline remains exact: `[100, 85, 55, 45]` across `43` events / `9` groups / `4` alerts.
  - With verified hybrid model active: `(100, 0.895704 -> 100)`, `(85, 0.209772 -> 87)`, `(55, 0.830714 -> 63)`, `(45, 0.139705 -> 46)`.
- **Held-Out Evaluation Reconciliation (`ml/reports/evaluation_summary.json`):**
  - Held-out `mean_precision_at_10`: Rules-only baseline `0.5333` -> Promoted Random Forest `0.65`.
- **Tamper / Missing Model Fallback:** Missing artifact paths or SHA-256 digest mismatches cleanly trigger `rules-only` fallback without blocking ingestion or alert creation.
