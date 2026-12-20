# SOCMind AI 6.1 — Native Router Control & Network Policy Enforcement

- **Branch:** `feature/socmind-6-1-native-router-control` (based on `91c9e34`)
- **Router:** Airtel `AAP4221ZY` (`https://192.168.1.1`), Firmware `AAP4221ZY_R_1.11`
- **Live router access rules modified:** **NONE**
- **Azure deployment / `main` merge:** **NOT performed** (review branch only)

## 1. Read-Only Router TLS Certificate Discovery

Inspected `192.168.1.1:443` via `openssl s_client` (metadata only, zero login attempts, zero bypass):
- **Subject:** `C=IN, ST=UP, L=NOIDA, O=Bharti Airtel, OU=Airtel-CPE, CN=Airtel-CPE-0001`
- **Issuer:** `DC=COM, DC=UCCLOCAL, CN=UCCLOCAL-CPUNLYNCOTZT01-CA-1`
- **Validity:** `Apr 16 18:39:52 2024 GMT` – `Apr 14 18:39:52 2034 GMT`
- **SHA-256 Fingerprint:** `00:F6:A8:4E:4D:23:5D:DE:56:EE:B2:E8:E5:E2:3B:56:90:DF:08:6B:BB:7B:9D:50:31:23:FA:F9:BA:60:2A:A7`

Why system trust fails: the certificate is issued by Airtel's private corporate CA (`UCCLOCAL-CPUNLYNCOTZT01-CA-1`) and uses `CN=Airtel-CPE-0001` instead of `192.168.1.1`. `verify_peer_cert_pin()` in `collector/airtel_nac_adapter.py` enforces constant-time SHA-256 leaf fingerprint matching **when explicitly pinned by the owner** — TLS verification is never silently disabled.

## 2. Implemented & Verified in Phase 6.1

1. **Durable SQLite outbox for Phase 5.9 SIEM publisher (`collector/edge_siem_publish.py`):**
   - Persists open findings to `~/.local/state/socmind-edge-intelligence/siem-outbox.sqlite3` before attempting HTTP delivery (`MAX_OUTBOX=1000`, `MAX_OUTBOX_AGE=7d`, deterministic SHA-256 dedup key).
   - Short-lived findings that open and close during connectivity outages are preserved and flushed on reconnect.
   - HTTP `401`/`403` stops delivery (exit `77`) without discarding queued findings; HTTP `429`/5xx/network failures retain items with exponential backoff.
2. **Native Policy Enforcement & Verification Adapter (`collector/airtel_nac_adapter.py`):**
   - `RouterWriteTransport` protocol separating verified router transport logic from policy enforcement.
   - Before-and-after readback verification: `execute_and_verify()` reads `PolicyState` before applying, executes the change, re-reads `PolicyState`, and returns `verified` **only** when post-change readback matches the target state.
   - Bounded retry loop with exponential backoff + best-effort rollback to `before` state on mismatch.
   - `PauseTracker` for deterministic temporary internet suspension and automatic `resume` restoration once `paused_until` expires.
   - Auto-refusal for protected MACs (gateway, monitoring workstation, explicitly trusted devices) and dry-run default (`--allow-live-router-writes` required).
   - `nac_edge_agent.py` updated to delegate directly to `AirtelAAP4221ZYPolicyAdapter`.
3. **Preserved UI, collectors & security invariants:**
   - All existing dashboard tabs (including the 6.0 **Access Control** tab), light/dark themes, monitoring collectors, SIEM functions, and Azure production remain intact.
   - `auto_block_enabled` remains `false`; admin + CSRF + explicit `confirm: true` + replay nonce + expiry enforced.

## 3. Verified vs. Blocked (Honest Matrix)

| Item | Status | Notes |
|---|---|---|
| Durable SIEM SQLite outbox (outage + recovery + dedup) | VERIFIED | Covered by `test_nac_61.py` |
| Before/after policy verification + retry + rollback | VERIFIED (mock transport) | Covered by `test_nac_61.py` |
| Temporary pause expiry / auto-restore tracker | VERIFIED (unit test) | Covered by `test_nac_61.py` |
| Protected gateway / workstation / trusted MAC guard | VERIFIED | `403 PROTECTED_DEVICE` / `rejected` |
| SHA-256 certificate pin validator | VERIFIED (unit test) | Constant-time `hmac.compare_digest` |
| Router TLS metadata inspection (`192.168.1.1:443`) | VERIFIED | Private Airtel CA identified |
| Live `AAP4221ZY_R_1.11` native write endpoints (MAC filter / parental / schedule / QoS) | BLOCKED (owner auth) | Requires owner-authenticated session + CA/pin approval |
| Live block/unblock test on designated non-critical device | BLOCKED (owner approval) | Do not execute until owner names device and approves |
| Authenticated live browser screenshots of Phase 6.1 NAC tab | NOT RUN (no live preview running) | Local preview daemons stopped on earlier server restart |

## 4. Owner-Approved Live Discovery & Test Procedure

1. Confirm whether to trust the inspected router certificate SHA-256 fingerprint (`00:F6:A8:4E:4D:23:5D:DE:56:EE:B2:E8:E5:E2:3B:56:90:DF:08:6B:BB:7B:9D:50:31:23:FA:F9:BA:60:2A:A7`) or supply an independently verified `SOCMIND_ROUTER_CA_BUNDLE`.
2. Sign in interactively to `https://192.168.1.1/cgi-bin/indexmain.cgi` and inspect the native MAC Filter / Parental Control / Schedule / QoS pages to capture exact read/write form contracts.
3. Implement `RouterWriteTransport` for the verified endpoints inside `collector/airtel_nac_adapter.py`.
4. Designate **one** non-critical test device for an owner-approved live block → verify → rollback cycle before enabling any capability flag in production.
