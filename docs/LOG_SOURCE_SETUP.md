# Log Source Management & Ingestion Setup (`/sources`)

Administrators register authorized log sources on `/sources`. Analysts can inspect source health but cannot create sources, disable sensors, or rotate credentials (`403 Forbidden`).

## Supported Adapters (`socmind_service/adapters.py`)

| Source Type | Accepted Input Fields | Normalization Behavior |
|---|---|---|
| `csv_json` | Batch upload `event_ref, occurred_at, source_ip, user_ref, asset_ref, outcome` | Strict RFC/ISO-8601 UTC + single IP validation |
| `ingest_api` | Normalized JSON event object | Direct structured ingestion with optional `dest_ip`, ports, `protocol` |
| `app_auth` | `event_id/event_ref, timestamp/occurred_at, client_ip/source_ip, user/user_ref, app/asset_ref, result/outcome` | Maps `auth_success` / `denied` / `ok` / `failed` to `success` / `failure` |
| `linux_auth` | `id/event_ref, ts/occurred_at, rhost/source_ip, user, host/asset_ref, message/outcome` | Infers authentication outcome from PAM/sshd failure keywords |
| `web_access` | `request_id, timestamp, remote_addr, username, service, status` | Maps HTTP `401`/`403`/`>=400` auth endpoints to `failure`; `2xx`/`3xx` to `success` |
| `firewall` | `log_id, timestamp, src_ip, dst_ip, src_port, dst_port, action` | Maps `deny`/`drop`/`block`/`reject` to `failure`; `allow`/`permit` to `success` |
| `synthetic` | Internal Demo Simulator schema | Used exclusively by Demo Simulator (`data_mode="demo"`) |

## Security Controls

1. **One-Time Ingestion Key (`smk_...`)**: Displayed once in a modal upon creation or key rotation; stored only as a SHA-256 digest in `ingestion_credentials.key_hash`.
2. **Secret Stripping**: Keys matching `password`, `passwd`, `secret`, `token`, `cookie`, `authorization`, `api_key`, or `session_id` are excluded from stored `metadata_json`.
3. **Failed-Event Quarantine**: Malformed timestamps or CIDR/invalid IPs are isolated in `failed_events_quarantine` with bounded raw excerpts so a single bad record does not break a valid batch.
4. **Example Ingestion Request**:
```bash
curl -X POST http://127.0.0.1:8000/api/v1/ingest/events \
  -H "Content-Type: application/json" \
  -H "X-Ingest-Key: smk_your_once_displayed_key" \
  -d '{
    "event_ref": "ssh-evt-1001",
    "occurred_at": "2026-12-18T12:00:00Z",
    "source_ip": "198.51.100.14",
    "user_ref": "devops_user",
    "asset_ref": "payroll",
    "outcome": "failure"
  }'
```
