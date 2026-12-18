# Viva Defense Questions & Answers

**Q1: Why does SOCMind AI use deterministic detection rules (`R1`, `R2`, `R3`) as the primary engine instead of purely relying on Machine Learning?**  
Deterministic rules give exact, repeatable, auditable security detections (`100, 85, 55, 45` on `demo.csv`) with zero model-drift risk. When enabled and verified via SHA-256 checksum, the Scikit-learn Random Forest acts strictly as a bounded risk adjustment (`±10` points), and the platform automatically falls back to `rules_only` if the artifact is missing or tampered with.

**Q2: How do you guarantee that Demo Mode simulations never contaminate Live Mode alerts or Threat Map visualizations?**  
Every record in `events`, `alerts`, `incidents`, `log_sources`, `notifications`, and `copilot_conversations` includes a constrained `data_mode IN ('demo','live')` column. All overview, monitoring, threat map, alert, and Copilot retrieval queries filter by `data_mode`, and simulated geographic coordinates are explicitly flagged `is_simulated = true`.

**Q3: Why did you choose Server-Sent Events (SSE) instead of WebSockets or Apache Kafka?**  
SOC telemetry dashboards primarily stream read-only events and alerts from backend to browser. SSE runs natively over standard HTTP/HTTPS without extra protocol complexity, supports browser `EventSource` reconnection, and integrates with an in-process bounded `SSEBroker` appropriate for a single-developer deployment.

**Q4: How do you prevent indirect prompt injection when the AI Copilot investigates logs or analyst notes?**  
`copilot.py` treats all logs and notes as untrusted text, stripping instruction patterns (`ignore previous instructions`, `system:`, `execute sql`, control chars) via `sanitize_untrusted_text()`, limits Copilot to 11 read-only parameterized Python tools (no arbitrary SQL or OS execution), enforces conversation ownership per user, and sanitizes Markdown output with `DOMPurify` on the client.

**Q5: How does continuous live correlation avoid creating duplicate alerts when late or out-of-order events arrive?**  
`correlate_source_events` groups events by `(source_ip, asset_ref, 5-minute UTC window_start, data_mode)`. If an alert already exists for that tuple, new evidence links are appended and risk/rules/facts are updated while preserving existing analyst ownership, triage state (`investigating`/`escalated`), and investigation notes.

**Q6: Why doesn't the Threat Map plot every IP address in Live Mode?**  
Private/RFC 1918 and reserved IPs have no public internet geography, and GeoIP databases are optional. SOCMind backend (`geoip.py`) never invents coordinates for unlocated or private IPs; instead, it counts them under `Events Without Geo` and notes that public IP geolocation is approximate city/ISP level.
