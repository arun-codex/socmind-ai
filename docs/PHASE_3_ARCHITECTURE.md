# Phase 3 System Architecture

SOCMind AI is designed as a modular, single-developer-friendly platform separating **Demo Mode** (synthetic demonstrations) from **Live Mode** (authorized security telemetry) across the frontend, API, database, and background processing layers.

## Overall System Architecture

```mermaid
flowchart LR
  subgraph Sources["Log Sources (Authorized / Synthetic)"]
    CSV["CSV / JSON Imports"]
    Agents["Syslog / App / Firewall Forwarders"]
    Sim["Demo Simulator Engine"]
  end

  subgraph Backend["FastAPI Backend (apps/service)"]
    API["REST + SSE Router (/api/v1)"]
    Adapters["Modular Normalizer Adapters"]
    Engine["R1 / R2 / R3 + Risk Scorer"]
    ML["Optional Random Forest (SHA-256 Verified)"]
    Geo["GeoIP Service (Private-Safe Fallback)"]
    Copilot["SOCMind Copilot + 11 Read-Only Tools"]
    Worker["Background Lease Worker"]
  end

  subgraph Storage["Durable Storage (PostgreSQL / SQLite)"]
    DB[("Tables: events, alerts, incidents,\nlog_sources, notifications, copilot_*")]
    Quarantine[("failed_events_quarantine")]
  end

  subgraph Frontend["Next.js App Router (apps/web)"]
    Dash["Overview, Alerts, Incidents"]
    Mon["/monitoring (SSE + 200-row Buffer)"]
    Map["/threat-map (MapLibre GL JS)"]
    Chat["/copilot + Contextual Drawer"]
  end

  CSV --> API
  Agents -->|"X-Ingest-Key"| API
  Sim -->|"data_mode=demo"| Adapters
  API --> Adapters
  Adapters -->|Valid| DB
  Adapters -->|Invalid| Quarantine
  Worker --> Engine
  API --> Engine
  Engine --> ML
  Engine --> Geo
  Engine --> DB
  API -->|"SSE Stream"| Mon
  DB --> Copilot
  Copilot --> Chat
  API --> Dash
  API --> Map
```

## Key Architectural Decisions (Viva Summary)

1. **PostgreSQL/SQLite Dual-Dialect ORM (`GUID`, `INETType`, `UTCDateTime`)**: Allows deterministic unit/integration testing via SQLite while preserving native PostgreSQL `UUID`, `INET`, and row-level append-only security in production.
2. **Server-Sent Events (SSE) Instead of Heavy Broker Infrastructure**: Single-process `SSEBroker` publishes committed events and alerts over standard HTTP/HTTPS connections without requiring Kafka or separate WebSocket clusters.
3. **Strict `data_mode` Column Isolation**: Every event, alert, incident, notification, and log source carries `data_mode IN ('demo','live')`. Demo simulations never leak into Live queues.
4. **Rules-First Detection + Optional ML Refinement**: Deterministic rules (`R1`, `R2`, `R3`) establish a transparent, auditable baseline score (`100, 85, 55, 45` on `demo.csv`); the Random Forest artifact only refines scores (`±10` points) when SHA-256 verification succeeds.
