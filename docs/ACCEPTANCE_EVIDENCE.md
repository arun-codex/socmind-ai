# SOCMind AI — Acceptance & Verification Evidence

| Check ID | Description | Verification Result |
| --- | --- | --- |
| T01 | Import `demo.csv` & `demo.json` (rules-only) | **PASS** — 43 accepted events, 9 groups, 4 alerts (`100, 85, 55, 45`), exact evidence counts (`11, 6, 5, 5`), CSV/JSON parity verified. |
| T02 | `invalid.csv` & `duplicate-id.csv` + 5 MiB limit | **PASS** — HTTP 422 on data row 2 with zero partial inserts; HTTP 413 on >5 MiB payload. |
| T03 | Submit identical bytes twice | **PASS** — First returns 202, repeat returns 200 with identical import ID and no duplicate events or alerts. |
| T04 | Time boundary checks | **PASS** — 5 failures in 120s triggers R1; 121s span and 09:05:00Z split-window produce 0 alerts. |
| T05 | Worker lease recovery | **PASS** — Expired lease reclaimed at attempt 2; stale `lease_token` prevented from late/duplicate commit. |
| T06 | RBAC, CSRF, rate limit, optimistic locking | **PASS** — Stale `version` returns 409; analyst `/audit` & `/users/{id}` return 403; missing CSRF returns 403; logout revokes session (401); login rate limit returns 429; last admin protected (409). |
| T07 | Incident escalation & closure | **PASS** — Atomic case creation & alert linking; closure blocked (409) while linked alerts remain non-terminal; valid closure writes audit log. |
| T08 | ML fallback & SHA-256 verification | **PASS** — Missing or tampered-SHA artifact falls back cleanly to rules-only (`model_score=None`) without fabricating scores; verified artifact executes hybrid scoring. |
| T09 | Redacted print report & no-store headers | **PASS** — `GET /incidents/{id}/report` omits source IPs, user aliases, and notes; `/api/v1/*` sets `Cache-Control: no-store`. |
| Build | Next.js App Router + TypeScript | **PASS** — `tsc --noEmit` and `next build` succeed across all 10 routes. |
