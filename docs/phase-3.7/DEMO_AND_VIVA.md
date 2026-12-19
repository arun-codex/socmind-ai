# SOCMind AI Phase 3.7 — Five-Minute Demo Script & Viva Guide

## 1. System Architecture (Phase 3.7 Hardened Contract)

```mermaid
flowchart LR
    B[Analyst Browser\nHTTPS] --> GW[Caddy 2.8 Gateway\nLocal Root CA]
    GW --> WEB[Next.js App Router\nLogin · Overview · Alerts\nInvestigation · Monitoring · Map · Benchmarks]
    GW --> API[FastAPI Service\nStrict COOKIE_NAME · Retry-After 429\nCSRF · RBAC · Read-Only Copilot]
    API --> PG[(PostgreSQL 16\nsocmind_app least-priv\nappend-only audit_log)]
    API --> GEO[Local DBIP-Country-Lite\nMMDB Read-Only]
    W1[Worker 1] --> PG
    W2[Worker 2] --> PG
    CLI[Owner Recovery CLI\naccount_recovery.py] --> PG
```

---

## 2. Five-Minute University Presentation Script

| Time | Action | Plain-English Talking Point |
| :--- | :--- | :--- |
| `0:00–0:35` | Open `https://localhost:8444/`, point to workspace badge, sign in privately | “This lab analyzes synthetic sign-in records. I can demonstrate it locally without sending data to a cloud model.” |
| `0:35–1:15` | Show Overview top-open-alert card and `43`-event `demo.csv` result (`9` groups, `4` alerts) | “The system groups events into nine windows. Four groups need review at scores 100, 85, 55, and 45.” |
| `1:15–2:20` | Click **Investigate top alert** / select the `85`-pt payroll case and inspect all six dots | “Five failures happened in 80 seconds. A login succeeded 18 seconds later. R3 adds 75 points and the critical payroll asset adds 10.” |
| `2:20–3:00` | Toggle **Hinglish**, **Beginner**, and click **Query backend Copilot** | “The explanation uses these exact records and stays in honest **Rules explanation** mode. A successful login alone cannot prove account takeover.” |
| `3:00–3:55` | Open `/monitoring`, pause/resume display, then open `/threat-map` | “I can pause the screen while backend ingestion keeps running. Unknown locations stay unknown rather than being invented.” |
| `3:55–4:40` | Open alert drawer, claim, add note, show incident & redacted report | “The analyst makes the decision. Stale edits are rejected, IPs/notes are redacted from reports, and actions stay in an append-only audit log.” |
| `4:40–5:00` | Open `/benchmarks` | “These are dated measured results (`51–203 ms` P95 reads at 50k rows). Extended `110 EPS` stress tests and local LLM inference remain clearly labeled as unverified/blocked.” |

> **Current live DB note (`socmind_p36_20261219`):** Demo mode currently holds `115` events (`5` alerts — the original `43` `demo.csv` rows plus subsequent synthetic activity) alongside `50,000` live events (`255` live alerts). Filter by the `demo.csv` import batch dropdown when presenting exact `43 → [100, 85, 55, 45]` parity!

---

## 3. Sixty-Second Hinglish Explanation (85-Point Payroll Alert)

> "Sir, yeh **Payroll** ka **85-point** alert demo dataset ke real login sequence se bana hai. Ek hi account par **80 seconds** mein **5 failed sign-in attempts** hue (`09:00:05` se `09:01:25 UTC`), aur **18 seconds** baad (`09:01:43 UTC`) usi account par **1 successful login** hua. Isliye **R3** (*success after repeated failures*) aur **R1** (*repeated failures*) dono match hue. Double-counting rokne ke liye strongest rule **R3** ka base score **75** liya jaata hai aur critical **Payroll** asset ke **+10** points judte hain — total **75 + 10 = 85**. Yeh risk score **review priority** hai, compromise probability nahi. Sirf login records se account takeover confirm nahi hota; user ka legitimate password retry bhi ho sakta hai. Copilot read-only rehta hai aur honestly **Rules explanation** show karta hai kyunki Ollama model laptop ki disk/RAM limit ki wajah se install nahi kiya gaya."

---

## 4. Ten Likely Examiner Questions (Plain English)

1. **Why isn't `R1 + R3` equal to `120`?** The strongest matching rule sets the base score (`R3 = 75`) so overlapping failure counts aren't double-counted; critical asset adds `+10` → `85`.
2. **Does `85` mean 85% chance of compromise?** No — it is a deterministic triage priority (`0–100`), not a probability.
3. **Why did Phase 3.7 refuse to start a third Docker stack?** Because `C:` free space fell to `0.13–1.81 GB` (below our `2.0 GB` safety guard) with `0.40–0.95 GB` free host RAM; the launcher protected Windows and preserved both existing databases.
4. **How do Phase 3.5, 3.6, and 3.7 stay isolated on `localhost`?** Separate Compose projects, PostgreSQL volumes, loopback ports (`8443`, `8444`, `8445`), and strict custom cookie names (`__Host-sid`, `__Host-socmind-p36`, `__Host-socmind-p37`) with zero legacy fallback in `require_staff`.
5. **How does password recovery work without an email server or public reset URL?** Via the owner-operated CLI `socmind_service.account_recovery`: explicit workspace confirmation, masked `getpass` entry, Argon2id hashing, role preservation, single-user session revocation, and sanitized audit logging.
6. **What happens if someone hammers the login form?** Server-side sliding-window rate limiting returns HTTP `429` with an exact `Retry-After` header, and the login UI disables submission with a live countdown.
7. **Why does the browser show a certificate warning on `https://localhost:8444/`?** Caddy uses a local ECC root CA not installed in the Windows trust store. OpenSSL verifies the chain cleanly (`Verify return code: 0 (ok)`), and we never silently install root certificates.
8. **Is the Copilot calling an LLM?** No — `AI_ENABLED=false` and `AI_ALLOW_EXTERNAL_DATA=false`; Ollama was deferred by choice. Deterministic output is clearly labeled **`Rules explanation`**.
9. **How do you protect logs and reports from leaking secrets or IPs?** API uses `socmind_app` (denied `UPDATE`/`DELETE` on `audit_log`), redacted reports omit IPs and notes, and logout clears in-memory live buffers and Copilot context.
10. **What remains unfinished?** Normal-browser CA trust (needs explicit approval), live Playwright E2E/screenshots (deferred in Constrained Mode), extended `100k` / `110 EPS` / soak benchmarks, Phase 3.5 credential rotation, and optional Ollama local inference.
