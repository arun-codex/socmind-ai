# Real-Time Security Monitoring (`/monitoring`)

The `/monitoring` workspace provides low-latency visibility into incoming authentication, firewall, web-access, and synthetic laboratory telemetry.

## Real-Time Event Processing Pipeline

```mermaid
flowchart TD
  A["Incoming Event / Batch (/api/v1/ingest/*)"] --> B{"X-Ingest-Key Valid & Active?"}
  B -->|No| B1["401 Unauthorized + Audit"]
  B -->|Yes| C["Normalize via Source Adapter & Strip Secrets"]
  C -->|Validation Error| D["Store in failed_events_quarantine"]
  C -->|Valid| E{"Duplicate external_ref?"}
  E -->|Yes| F["Idempotent Skip (duplicates += 1)"]
  E -->|No| G["Persist Event + Update SourceHealth"]
  G --> H["Continuous Correlation (correlate_source_events)"]
  H --> I["Commit DB Transaction"]
  I --> J["Publish Committed Event & Alert to SSEBroker"]
  J --> K["Frontend Bounded Buffer (max 200 rows)"]
```

## Alert Generation & Continuous Correlation

```mermaid
flowchart LR
  EV["Committed Events in 5-min UTC Bucket\n(source_ip + asset_ref + data_mode)"] --> R1{"R1: >=5 fails / user\nwithin 120s?"}
  EV --> R2{"R2: >=5 distinct accounts\nwithin 5m bucket?"}
  EV --> R3{"R3: Success within 120s\nafter >=3 failures?"}
  R1 --> Score["Compute Base Points +\nBreadth/Asset/Volume + ML (±10)"]
  R2 --> Score
  R3 --> Score
  Score --> Match{"Existing Alert for\n(source_ip, asset_ref, window_start, data_mode)?"}
  Match -->|No| Create["Create Alert + Emit Notification"]
  Match -->|Yes| Enrich["Update Evidence & Higher Risk/Rules\nPreserve Owner, State & Notes"]
```

## Resilience & Memory Safety

- **Pause Display**: Pausing the live table freezes browser rendering without interrupting backend ingestion, correlation, or storage.
- **Bounded Buffer**: Zustand store `useSocStore` caps `liveEvents` at `MAX_LIVE_BUFFER = 200`, preventing browser memory growth over multi-hour sessions.
- **Stream Reconnection**: The SSE client (`EventSource`) automatically reconnects with heartbeats (`keepalive`), while polling `/monitoring/stats` refreshes aggregate KPIs and charts.
