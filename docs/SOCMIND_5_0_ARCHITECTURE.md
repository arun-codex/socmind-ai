# SOCMind AI 5.0 — Architecture

**Branch:** `feature/socmind-5-production-ready` (built on Phase 4.18 `9008361`)  
**Stack:** Next.js 15 (App Router, TypeScript, Tailwind CSS) · FastAPI (Python 3.12, SQLAlchemy) · PostgreSQL 16 (Alembic `0008_fix_users_role_check`) · Docker Compose · Caddy HTTPS · Server-Sent Events (SSE)

## System Topology

```
Home / LAN (Authorized)                    Azure VM (socmind-server, 2 vCPU / 3.8 GiB)
┌─────────────────────────────────┐        ┌──────────────────────────────────────────┐
│ Airtel AAP4221ZY (192.168.1.1)  │        │ Caddy HTTPS Gateway (80/443 only)        │
│   └─ UDP 5514 syslog (LAN only)─┼─┐      │   ├─ /api/v1/*  → FastAPI (1 process)    │
│ Local Edge Collector            │ │      │   └─ /*         → Next.js (standalone)   │
│   ├─ linux (CPU/RAM/disk/auth)  │ │      │ Worker (scale=1)                         │
│   ├─ docker (host-isolated)     │ │      │ PostgreSQL 16 (internal Docker network)  │
│   ├─ wifi (wlan0 / Golu)        │ │HTTPS │   └─ persistent volume (no public 5432)  │
│   └─ router_syslog (allowlist) ─┼─┼─────►│                                          │
└─────────────────────────────────┘        └──────────────────────────────────────────┘
```

## Key Design Decisions

- **Single API process:** Keeps in-memory SSE broker consistent (`loop.call_soon_threadsafe()`) and fits comfortably inside 2 vCPU / 3.8 GiB RAM.
- **No public UDP syslog:** Home router syslog lands strictly on the local Edge Collector (UDP 5514, allowlisted to `192.168.1.1`), gets sanitized and deduplicated, and forwards over outbound HTTPS.
- **No Docker socket in API/Web:** Docker telemetry is pushed by a restricted host-side collector using a scoped token.
- **Zero fabricated metrics:** Demo and Live modes remain strictly isolated; unavailable metrics render as unavailable rather than `0`.
- **Shared `<WorldThreatMap />`:** MapLibre GL JS primary renderer with automatic 182-path interactive SVG fallback when WebGL is unavailable.
