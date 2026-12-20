# SOCMind AI 4.16 — Feature Coverage Matrix

| Integration / Area | Implementation | Backend Tests | Browser Tests | Real-Source Verification | Remaining Blocker / Note |
|---|---|---|---|---|---|
| Website Monitoring | Complete (HTTP, TLS, security headers, SSRF guard) | PASS (45/45 suite) | PASS | **VERIFIED LIVE** (`arunx.xyz` 200/60d/5-5, `SOCMind Prod` 200/89d/4-5) | Visitor analytics requires external API |
| Server / Linux Host | Complete (CPU, RAM, disk, load, collector token) | PASS | PASS | **VERIFIED LIVE** (local Linux: 6.1% CPU, 78.4% RAM, 70.4% disk, 2.26 load) | Production Azure VM not touched |
| Docker Monitoring | Complete (restricted collector, no socket in API) | PASS | PASS | **VERIFIED LIVE** (`15` real containers: `14` running, `1` stopped) | None locally |
| Wi-Fi & Network | Complete + dual-stack MAC dedup fix | PASS | PASS | **VERIFIED LIVE** (`11` unique LAN devices from `14` neighbor entries) | SNMPv3 not implemented |
| Endpoints (Windows) | Implemented (opt-in 4624/4625) | PASS (unit tests) | N/A | PENDING | No real Windows host attached |
| GitHub Monitoring | Implemented (read-only + webhook HMAC) | PASS | Verified route | PENDING | No live GitHub PAT configured |
| Threat Map | Shared MapLibre + interactive SVG fallback (182 paths) | PASS | PASS (WebGL + `--disable-webgl`) | VERIFIED (honest empty state in live mode) | Public IP coords need local GeoLite2 `.mmdb` |
| Modern `/` Dashboard | Complete (Command Bar, Map, Health, 4 live widgets, Timeline) | PASS | PASS (`1440`/`768`/`390`, 0 errors) | **VERIFIED LIVE** | `dataMode` resets to Demo on hard reload (intentional isolation) |
| External AI (Gemini) | Disabled (`ai_enabled: false`, `allow_external_data: false`) | PASS | Verified | BLOCKED | Pending rotated API key & approval |
