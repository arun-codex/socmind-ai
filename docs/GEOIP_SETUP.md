# GeoIP Lookup & Privacy Design

`socmind_service/geoip.py` performs all IP geolocation lookups exclusively on the backend. Browsers never send observed source IPs to external third-party geolocation APIs.

## Resolution Precedence

1. **Demo Mode (`data_mode = "demo"`)**: Documentation/RFC 5737 addresses (`192.0.2.x`, etc.) resolve through an explicit simulated lookup table (`SIMULATED_DEMO_GEO` / `SIMULATED_REGION_ANCHORS`) and are always flagged `is_simulated = true` in API responses and UI badges.
2. **Private / Reserved / Loopback / Multicast IPs (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.1`, etc.)**: In Live Mode, private IPs immediately return `is_private = true`, `latitude = None`, `longitude = None`, and increment `Events Without Geo`.
3. **Database Cache (`geolocation_cache`)**: Valid public IPs check cached lookups (`GEOIP_CACHE_TTL_HOURS`, default `24h`).
4. **Optional MaxMind GeoLite2/GeoIP2 Database (`GEOIP_DB_PATH`)**: If a `.mmdb` file is configured on disk and `geoip2` is installed, the backend resolves approximate coordinates locally without outbound network traffic.
5. **Offline Fallback**: If no `.mmdb` database is configured, public Live Mode IPs return `provider = "unconfigured"`, `latitude = None`, and remain visible in `/alerts` and `/monitoring` without fabricated map coordinates.

> **Important Analyst Note**: IP geolocation is approximate (often ISP or city-centroid level) and never constitutes proof of the physical location or identity of a threat actor.
