# SOCMind AI 5.0 — Demo & Viva Guide

## Demo Flow (5–7 Minutes)
1. **Login & RBAC:** Sign in as `admin` (show `viewer` is blocked with `403` on live endpoints).
2. **Modern SOC Dashboard (`/`):** Highlight Global Command Bar (`Stream: connected`, `Gemini telemetry: disabled`), embedded Threat Map (WebGL + automatic 182-path SVG fallback), Infrastructure Health strip, and 4 real monitoring widgets.
3. **Live Websites:** Show `arunx.xyz` (`HTTP 200`, TLS `60d`, `5/5` headers) and `SOCMind AI (Azure Prod)` (`HTTP 200`, TLS `89d`, `4/5` headers).
4. **Live Wi-Fi & Router Intelligence (`/infrastructure/networks`):** Show `SSID: Golu (wlan0)`, `-55 dBm`, gateway latency, `Hide Virtual (8)` separation, Observed Wi-Fi Topology, device Rename/Trust (`Badroom Display`), and 7 tabs honestly showing awaiting-auth banner for router-wide telemetry.
5. **Threat Map (`/threat-map`):** Toggle Demo vs Live isolation, explain approximate GeoIP privacy boundary, open Investigation Drawer.
6. **Edge Collector & Syslog:** Run `python3 collector/edge_collector.py --status` and show redaction/allowlist tests (`tests/test_phase50_syslog.py`).
