# SOCMind AI Phase 3.6 — Isolated Local HTTPS Preview & TLS Guide

## 1. Running Stacks (Isolated — Zero Cross-Writes)

| Stack | Compose Project | Preview URL | Local HTTP Redirect | Cookie Name | Database Volume | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 3.5 (preserved)** | `socmind_p35_20261218` | `https://localhost:8443/` | `8080` | `__Host-sid` | `socmind_p35_20261218_pgdata` | Untouched & running |
| **Phase 3.6 (current)** | `socmind_p36_20261219` | `https://localhost:8444/` | `8081` | `__Host-socmind-p36` | `socmind_p36_20261219_pgdata` | Active preview |

Both stacks bind only to local loopback interfaces for Phase 3.6 (`127.0.0.1:8444` and `127.0.0.1:8081`). Unrelated host services (such as `juice-shop` / port `3001`) and local SQLite `socmind_dev.db` were not modified.

---

## 2. Exact TLS Diagnosis (Why Browsers Show a Privacy Warning)

The browser warning on both `https://localhost:8443/` and `https://localhost:8444/` is **expected local-CA behavior**, **not** an expired certificate, wrong hostname, or rogue listener:

- **Listener ownership:** `wslrelay.exe` forwards Windows loopback ports `8443` / `8444` directly to the Caddy 2.8 reverse-proxy containers inside WSL2.
- **Certificate chain verification (OpenSSL inside WSL2):** `Verify return code: 0 (ok)` against the stored local Caddy root CA certificate.
- **Windows `curl.exe` Schannel caveat:** Windows Schannel fails with `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` because Caddy's internal local CA has no CRL/OCSP responder. Use WSL2 OpenSSL `curl --cacert` for strict automated checks.

### Phase 3.6 Certificate Fingerprints (`socmind_p36_20261219`)

- **Root CA file:** `artifacts/phase-3.6/run_20261219_054957/certs/caddy-root.crt`
- **Root Subject:** `CN=Caddy Local Authority - 2026 ECC Root`
- **Root Validity:** `Dec 19 06:05:12 2026 GMT` – `Oct 27 06:05:12 2036 GMT`
- **Root SHA-256:** `EE:86:61:A0:5B:8C:C8:20:8F:C7:2D:9C:CB:36:4A:02:A9:B9:69:39:91:CA:88:02:B8:EA:6D:5A:F5:99:15:86`
- **Served Leaf Validity:** `Dec 19 06:05:12 2026 GMT` – `Dec 19 18:05:12 2026 GMT` (auto-rotated by Caddy)
- **Served Leaf SHA-256:** `82:EC:DA:1C:E7:34:88:DD:64:EB:1B:A8:01:A9:A2:CA:84:7D:B5:C6:6D:9E:6B:08:DD:59:7B:9F:D4:61:7A:CA`

### Phase 3.5 Certificate Fingerprints (`socmind_p35_20261218`, preserved)

- **Root CA file:** `artifacts/phase-3.5/run_20261218_210845/certs/caddy-root.crt`
- **Root Validity:** `Dec 19 03:47:41 2026 GMT` – `Oct 27 03:47:41 2036 GMT`
- **Root SHA-256:** `81:5B:BB:72:14:21:A4:BB:6F:7D:08:EF:EF:87:B7:00:2C:0B:1A:50:25:17:F1:11:02:0C:2E:11:D8:8F:5A:BF`
- **Served Leaf SHA-256:** `37:87:10:21:69:C1:AA:3C:D7:76:9C:05:44:57:43:AA:6D:76:EC:D9:05:B8:73:AF:02:E2:C1:F3:3D:9E:5C:E3`

---

## 3. Repeatable Local Preview Commands (Windows PowerShell)

All scripts quote paths safely and preserve database volumes (no `down -v`, no secrets printed):

```powershell
# 1. Read-only preflight check (runtimes, disk, RAM, ports, WSL2, CA & /api/v1/health)
& "c:\User\New folder\scripts\p36_preflight.ps1" `
  -CaPath "c:\User\New folder\artifacts\phase-3.6\run_20261219_054957\certs\caddy-root.crt"

# 2. Check container status
& "c:\User\New folder\scripts\p36_preview.ps1" -Action status

# 3. Start stack idempotently (preserves --scale worker=2 and DB volumes)
& "c:\User\New folder\scripts\p36_preview.ps1" -Action start

# 4. Open verified preview in default browser
& "c:\User\New folder\scripts\p36_preview.ps1" -Action open

# 5. Non-destructive stop (volumes intact)
& "c:\User\New folder\scripts\p36_preview.ps1" -Action stop
```

---

## 4. Optional Manual Browser Trust & Removal (User-Controlled)

SOCMind AI **never** installs certificates into your Windows trust store automatically. If you want a padlock without browser warnings during your university viva, you may manually install **only the Phase 3.6 Current-User root cert** and remove it immediately after the presentation:

```powershell
# Add (Current User only — requires explicit user confirmation dialog)
certutil -user -addstore Root "c:\User\New folder\artifacts\phase-3.6\run_20261219_054957\certs\caddy-root.crt"

# Inspect thumbprint before removing
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like "*Caddy Local Authority*" } | Format-List Subject,Thumbprint,NotAfter

# Remove ONLY the Phase 3.6 root cert after demo (replace <THUMBPRINT> from above; SHA-1 thumbprint differs from SHA-256)
certutil -user -delstore Root <THUMBPRINT>
```

> **Note:** Both Phase 3.5 and Phase 3.6 use the CN `Caddy Local Authority - 2026 ECC Root`, so always delete by **exact thumbprint** rather than by subject name.

---

## 5. Sign-In Credentials Location

Generated local passwords are stored **only** in the gitignored file:
`artifacts/phase-3.6/run_20261219_054957/private/.env.p36` (`chmod 600`).
Handles: `p36_admin` (Admin) and `p36_analyst` (Analyst). Never commit, screenshot, or paste `.env.p36` contents into reports.
