# SOCMind Copilot (`/copilot` & Contextual Drawer)

SOCMind Copilot is an integrated defensive security assistant designed to explain alerts, risk breakdowns, detection rules (`R1`/`R2`/`R3`), incident timelines, and trends without autonomous destructive authority.

## AI Copilot Request Lifecycle

```mermaid
sequenceDiagram
  participant User as Analyst / Student
  participant UI as Copilot UI (Marked + DOMPurify)
  participant API as FastAPI Copilot Router
  participant Tools as 11 Read-Only Retrieval Tools
  participant Provider as Deterministic or Optional LLM

  User->>UI: Ask question (Analyst / Beginner; en / hi / hinglish)
  UI->>API: POST /api/v1/copilot/conversations/{id}/stream
  API->>API: Verify CSRF, Ownership & Rate Limit (20/min)
  API->>Tools: Query bounded records (data_mode isolated)
  Tools-->>API: Sanitized facts + evidence_refs
  API->>Provider: Deterministic builder or redacted LLM call
  Provider-->>API: Structured sections + recommendation
  API-->>UI: Chunked SSE stream + verified evidence links
```

## 11 Restricted Read-Only Tools (`socmind_service/copilot.py`)

1. `get_alert_summary(db, alert_id, data_mode)`
2. `get_incident_summary(db, incident_id, data_mode)`
3. `get_related_events(db, alert_id, data_mode, limit)`
4. `get_risk_breakdown(db, alert_id, data_mode)`
5. `get_alert_statistics(db, data_mode)`
6. `get_detection_rule(rule_id)`
7. `get_asset_summary(db, data_mode)`
8. `get_recent_critical_alerts(db, data_mode, limit)`
9. `get_security_trends(db, data_mode, minutes)`
10. `get_model_performance(db)`
11. `get_authorized_knowledge_articles(topic)`

## Explanation Modes & Languages

- **Analyst Mode**: Technical breakdowns detailing rule mechanics, UTC window boundaries, MITRE ATT&CK `T1110` context, and risk formula weights.
- **Beginner Mode**: Plain-English explanations designed for students and viva demonstrations.
- **Languages**: `en` (English), `hi` (Hindi), and `hinglish`.
- **Transparent Labeling**: When `AI_ENABLED=false` or `AI_PROVIDER=deterministic`, responses explicitly label `"Deterministic analysis"` and are never presented as generative LLM output.
