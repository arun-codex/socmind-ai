# SOCMind AI Phase 3.7 — Quick Start Guide

## 1. Current Workspace & Preview Status

Because this laptop currently runs in **Constrained Mode** (`C:` free space below the `2.0 GB` safety guard and host free RAM `< 0.75 GB`), the **Phase 3.7 launcher intentionally refuses to build or start a third Docker stack** (`socmind_p37_lab` on `https://localhost:8445/`).

- **Prepared Phase 3.7 Target (not started yet):** `socmind_p37_lab` → `https://localhost:8445/` (cookie `__Host-socmind-p37`, isolated override `infra/compose.p37.yml`).
- **Last Verified Running Baseline (preserved intact):** `socmind_p36_20261219` → `https://localhost:8444/` (`demo` + `live` PostgreSQL 16 DB, `p36-api`, local `DBIP-Country-Lite` GeoIP, deterministic Copilot **`Rules explanation`**).
- **Older Preserved Baseline (untouched):** `socmind_p35_20261218` → `https://localhost:8443/`.

---

## 2. One-Click Startup & PowerShell Commands

All scripts handle paths with spaces and work from any directory. No execution-policy bypass and no administrator elevation are required.

### Option A — Double-Click Launcher
Double-click `C:\User\New folder\Start-SOCMind.cmd`. It runs `scripts\p37_preview.ps1 -Action open`, checks resource safety first, refuses unsafe startup in Constrained Mode, and opens the verified HTTPS preview once ready.

### Option B — PowerShell Commands
```powershell
Set-Location -LiteralPath 'C:\User\New folder'

# Read-only status (default when -Action is omitted)
.\scripts\p37_preview.ps1 -Action status

# Full read-only host, WSL2, Docker, port, and CA preflight
.\scripts\p37_preflight.ps1 -CaPath "c:\User\New folder\artifacts\phase-3.6\run_20261219_054957\certs\caddy-root.crt"

# Open isolated Phase 3.7 lab (safe guard blocks until disk/RAM recover)
.\scripts\p37_preview.ps1 -Action open

# Non-destructive stop (only affects socmind_p37_*; volumes preserved)
.\scripts\p37_preview.ps1 -Action stop

# Lightweight verification (SQLite pytest + ESLint + TypeScript)
.\scripts\p37_verify.ps1 -Profile smoke

# To inspect the preserved Phase 3.6 preview separately:
.\scripts\p36_preview.ps1 -Action open
```

---

## 3. Private Sign-In Steps (Never Share Passwords)

- **Handles for preserved Phase 3.6 (`https://localhost:8444/`):** `p36_admin` (Administrator) and `p36_analyst` (Analyst).
- **Where local passwords live:** gitignored `artifacts/phase-3.6/run_20261219_054957/private/.env.p36` (open privately on your laptop; **never** paste it into chat, screenshots, or Git).
- **Note on browser warning:** Windows Chrome does not trust Caddy's local ECC root CA by default. See `docs/phase-3.6/LOCAL_PREVIEW.md` for the exact public SHA-256 fingerprint and explicit, optional Current-User trust and rollback steps.

---

## 4. Owner-Operated Local Account Recovery (No Public Reset URL)

To reset one forgotten account password locally (masked interactive prompt only; never puts passwords in command arguments):

```powershell
# Inside the target workspace environment / container:
python -m socmind_service.account_recovery --handle <staff-handle> --confirm-project <API_INSTANCE_ID>
```

This verifies the target project, prompts twice with hidden input, hashes with Argon2id, preserves role and active status, revokes **only** that user's active sessions, appends a sanitized `account.password_recovered` audit record, and verifies the stored hash before committing.

---

## 5. Offline / No-Internet Operation

- Core SOCMind UI, Recharts, local `world.json` map geometry, local `DBIP-Country-Lite` GeoIP MMDB, and deterministic Copilot **`Rules explanation`** run **100% locally** with zero external AI calls (`AI_ENABLED=false`, `AI_ALLOW_EXTERNAL_DATA=false`).
- Service worker `apps/web/public/sw.js` caches only public static assets (`/manifest.webmanifest`, `/icon.svg`, `/samples/demo.csv`) and **never** caches `/api/v1/*` responses.
