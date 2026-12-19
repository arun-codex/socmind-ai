# SOCMind AI Phase 3.8 — Google Gemini Setup & Security Guide

> **Security notice:** Never paste a Gemini API key into chat, source code, Git, screenshots, or browser env variables (`NEXT_PUBLIC_*`). If a key was ever pasted into chat, **revoke/rotate it in [Google AI Studio](https://aistudio.google.com/apikey)** before running a live cloud test.

---

## 1. Safe Default Configuration (Zero Cloud Calls)

Add these optional variables only to an isolated backend private `.env` file (never committed). All defaults keep Gemini **disabled**:

```dotenv
# Legacy & global AI switches
AI_ENABLED=false
AI_PROVIDER=deterministic
AI_ALLOW_EXTERNAL_DATA=false

# Phase 3.8 Google Gemini API (strictly verified built-in demo only)
GEMINI_ENABLED=false
GEMINI_DATA_SCOPE=verified_demo_only
GEMINI_MODEL=gemini-3.1-flash-lite
GEMINI_API_KEY=
GEMINI_API_KEY_FILE=
GEMINI_API_REVISION=2026-05-20
GEMINI_CONNECT_TIMEOUT_SECONDS=3
GEMINI_TOTAL_TIMEOUT_SECONDS=15
GEMINI_MAX_OUTPUT_TOKENS=512
GEMINI_MAX_REQUEST_BYTES=8192
GEMINI_MAX_RESPONSE_BYTES=131072
GEMINI_MAX_CONCURRENT=1
GEMINI_MAX_CALLS_PER_RUN=0
GEMINI_MAX_CALLS_PER_DAY=0
```

Setting `GEMINI_MAX_CALLS_PER_RUN=0` or `GEMINI_MAX_CALLS_PER_DAY=0` guarantees **zero outbound calls** even if other flags are enabled.

---

## 2. How to Arm One Controlled Cloud Smoke Test (Owner-Operated)

1. Create a **fresh** API key in [Google AI Studio](https://aistudio.google.com/apikey) (keep free tier / do not enable paid billing unless you explicitly choose to).
2. Store it privately in a read-only file outside Git and outside Docker build contexts (or pass via process-scoped `GEMINI_API_KEY` inside your own private terminal — **never** on command-line arguments).
3. In your private isolated backend environment only, set:
   ```dotenv
   AI_ENABLED=true
   AI_PROVIDER=gemini
   AI_ALLOW_EXTERNAL_DATA=true
   GEMINI_ENABLED=true
   GEMINI_DATA_SCOPE=verified_demo_only
   GEMINI_MODEL=gemini-3.1-flash-lite
   GEMINI_API_KEY_FILE=/run/secrets/gemini_api_key
   GEMINI_MAX_CALLS_PER_RUN=1
   GEMINI_MAX_CALLS_PER_DAY=1
   ```
4. Validate readiness **without** sending a cloud call:
   ```powershell
   Set-Location -LiteralPath 'C:\User\New folder'
   .\scripts\p38_verify.ps1 -Profile gemini-smoke -MaxCloudCalls 1
   ```
5. Open the isolated app, sign in as an authorized analyst/admin, open the `85`-point Payroll demo alert in `/investigation`, choose **What should I check next?**, click **Ask Gemini**, review the exact sanitized JSON summary, and click **Send synthetic summary** once.

---

## 3. Rollback to Local-Only Mode

To return immediately to zero cloud calls (preserving all alerts, notes, incidents, and conversations):
- Set `GEMINI_ENABLED=false` (or `AI_PROVIDER=deterministic` and `GEMINI_MAX_CALLS_PER_RUN=0`), remove the secret file / unset `GEMINI_API_KEY`, and restart only the `api` service.
- Verify `GET /api/v1/admin/copilot/status` reports `available_to_test: false` and `key_present: false`.

---

## 4. Common Failure Codes & Safe Meanings

| Reason Code | Cause | Automatic Retry? | Action |
| :--- | :--- | :--- | :--- |
| `gemini_disabled` / `ai_disabled` | Feature switch off | No (`0` calls) | Expected offline default |
| `key_missing` | No key in backend env or secret file | No (`0` calls) | Supply a fresh private key |
| `budget_zero` / `run_budget_exhausted` / `daily_budget_exhausted` | Allowance reached | No (`0` calls) | Local explanation remains available |
| `live_data_excluded` / `untrusted_upload_digest` | Non-built-in or Live record | No (`0` calls) | Cloud calls are restricted to built-in `demo.csv`/`demo.json` |
| `auth_error` (`401`) / `permission_denied` (`403`) | Invalid key or restricted project | No | Rotate/check key in Google AI Studio |
| `model_not_found` (`404`) | Model unavailable for project | No | Verify `GEMINI_MODEL` compatibility |
| `rate_limited` (`429`) | Provider quota hit | No | Wait before manual retry; local fallback shown |
| `timeout` / `network_error` | Deadlines or offline laptop | No | Local explanation shown automatically |
| `redirect_blocked` | Upstream returned HTTP `3xx` | No | Blocked to prevent SSRF/exfiltration |
| `schema_validation_failed` / `unsupported_certainty` / `missing_required_evidence_ref` | Invalid or unsafe model output | No | Output discarded; truthful fallback displayed |
