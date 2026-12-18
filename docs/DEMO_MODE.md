# Demo Mode & Synthetic Simulator (`/demo`)

`/demo` provides deterministic, self-contained security scenarios for demonstrations and university viva defense without touching external networks or generating real attacks.

## Isolation Guarantee

- All simulator records are tagged `data_mode = "demo"` and attributed to the seeded `"Synthetic Demo Lab Generator"` source (`source_type = "synthetic"`).
- Switching the top-bar toggle between **Demo** and **Live** filters `/`, `/monitoring`, `/threat-map`, `/alerts`, `/incidents`, `/events`, `/copilot`, and `/notifications`.
- Simulated geographic locations use RFC 5737 test ranges (`192.0.2.x`) or synthetic region anchors with `is_simulated = true`.

## Supported Scenarios

- `normal_activity`: Routine low-frequency successful/occasional failed logins
- `repeated_failures`: Single-account brute force triggering `R1`
- `multi_account`: Password spraying across multiple accounts triggering `R2`
- `success_after_failures`: Repeated failures followed by compromise success (`R1 + R3`)
- `high_volume`: Multi-vector bursts (`R1 + R2 + R3`) suited for one-click guided viva demos
- `unusual_timing`: Off-hour access attempts
- `benign_fp`: Shared NAT/service retry traffic illustrating false-positive analysis
- `source_failure`: Demonstrates `source_disconnected` advisory notification
- `worker_recovery`: Emits worker lease recovery advisory
- `ai_unavailable`: Demonstrates deterministic Copilot fallback advisory

Users can configure deterministic random seeds, event frequency (`EPS`), duration, and simulated geographic region (`global`, `eu`, `apac`, `na`), or trigger `Reset synthetic session` to clear synthetic demo artifacts cleanly.
