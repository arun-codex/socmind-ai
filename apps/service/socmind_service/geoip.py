"""Backend-only IP Geolocation service with GeoIP fallback and explicit demo labeling."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from socmind_service.config import get_settings
from socmind_service.models import GeolocationCache

# Simulated geographic dataset strictly for Demo Mode documentation/RFC5737 & lab IPs.
# Never used to misrepresent Live Mode private or unknown IPs.
SIMULATED_DEMO_GEO: dict[str, dict[str, Any]] = {
    "192.0.2.10": {"cc": "DE", "country": "Germany", "city": "Frankfurt", "region": "EU", "lat": 50.1109, "lon": 8.6821},
    "192.0.2.20": {"cc": "SG", "country": "Singapore", "city": "Singapore", "region": "APAC", "lat": 1.3521, "lon": 103.8198},
    "192.0.2.30": {"cc": "US", "country": "United States", "city": "Ashburn", "region": "NA", "lat": 39.0438, "lon": -77.4874},
    "192.0.2.40": {"cc": "JP", "country": "Japan", "city": "Tokyo", "region": "APAC", "lat": 35.6762, "lon": 139.6503},
    "192.0.2.50": {"cc": "GB", "country": "United Kingdom", "city": "London", "region": "EU", "lat": 51.5074, "lon": -0.1278},
    "192.0.2.60": {"cc": "NL", "country": "Netherlands", "city": "Amsterdam", "region": "EU", "lat": 52.3676, "lon": 4.9041},
    "192.0.2.70": {"cc": "IN", "country": "India", "city": "Mumbai", "region": "APAC", "lat": 19.0760, "lon": 72.8777},
    "192.0.2.80": {"cc": "CA", "country": "Canada", "city": "Toronto", "region": "NA", "lat": 43.6532, "lon": -79.3832},
}

SIMULATED_REGION_ANCHORS: list[dict[str, Any]] = [
    {"cc": "US", "country": "United States", "city": "New York", "region": "NA", "lat": 40.7128, "lon": -74.0060},
    {"cc": "DE", "country": "Germany", "city": "Frankfurt", "region": "EU", "lat": 50.1109, "lon": 8.6821},
    {"cc": "IN", "country": "India", "city": "Bengaluru", "region": "APAC", "lat": 12.9716, "lon": 77.5946},
    {"cc": "SG", "country": "Singapore", "city": "Singapore", "region": "APAC", "lat": 1.3521, "lon": 103.8198},
    {"cc": "GB", "country": "United Kingdom", "city": "London", "region": "EU", "lat": 51.5074, "lon": -0.1278},
    {"cc": "BR", "country": "Brazil", "city": "São Paulo", "region": "SA", "lat": -23.5505, "lon": -46.6333},
    {"cc": "JP", "country": "Japan", "city": "Tokyo", "region": "APAC", "lat": 35.6762, "lon": 139.6503},
    {"cc": "AU", "country": "Australia", "city": "Sydney", "region": "APAC", "lat": -33.8688, "lon": 151.2093},
]

# Optional simulated asset coordinates ONLY for Demo Mode arc visualization (never invented in Live Mode)
SIMULATED_DEMO_ASSETS: dict[str, dict[str, Any]] = {
    "payroll": {"city": "Vadodara Lab (Sim)", "country": "India", "lat": 22.3072, "lon": 73.1812},
    "portal": {"city": "Mumbai Hub (Sim)", "country": "India", "lat": 19.0760, "lon": 72.8777},
    "vpn-gateway": {"city": "Vadodara Lab (Sim)", "country": "India", "lat": 22.3072, "lon": 73.1812},
    "web-api": {"city": "Mumbai Hub (Sim)", "country": "India", "lat": 19.0760, "lon": 72.8777},
}


@dataclass(frozen=True)
class GeoLookupResult:
    ip_address: str
    is_private: bool
    is_simulated: bool
    country_code: str | None
    country_name: str | None
    city: str | None
    region: str | None
    latitude: float | None
    longitude: float | None
    provider: str


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
            or _is_rfc5737_doc(addr)
        )
    except ValueError:
        return True


def _is_rfc5737_doc(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv4Address):
        doc_nets = (
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
        )
        return any(addr in net for net in doc_nets)
    return addr in ipaddress.ip_network("2001:db8::/32")


def _try_local_mmdb(ip_str: str) -> GeoLookupResult | None:
    db_path = get_settings().geoip_db_path.strip()
    if not db_path or not Path(db_path).is_file():
        return None
    try:
        import maxminddb  # optional dependency if local GeoLite2 DB is mounted

        with maxminddb.open_database(db_path) as reader:
            rec = reader.get(ip_str)
            if not isinstance(rec, dict):
                return None
            loc = rec.get("location") or {}
            country = rec.get("country") or {}
            city = rec.get("city") or {}
            lat = loc.get("latitude")
            lon = loc.get("longitude")
            if lat is None or lon is None:
                return None
            return GeoLookupResult(
                ip_address=ip_str,
                is_private=False,
                is_simulated=False,
                country_code=country.get("iso_code"),
                country_name=(country.get("names") or {}).get("en"),
                city=(city.get("names") or {}).get("en"),
                region=None,
                latitude=float(lat),
                longitude=float(lon),
                provider="local_mmdb",
            )
    except Exception:  # noqa: BLE001
        return None


def resolve_ip_location(db: Session, ip_str: str, *, data_mode: str) -> GeoLookupResult:
    """Resolve approximate IP coordinates with DB caching, offline fallback, and strict Demo/Live separation."""
    now = datetime.now(timezone.utc)
    if data_mode == "demo":
        # Demo Mode uses explicit simulated geographic mapping (never treated as live truth)
        if ip_str in SIMULATED_DEMO_GEO:
            g = SIMULATED_DEMO_GEO[ip_str]
        else:
            idx = sum(ord(ch) for ch in ip_str) % len(SIMULATED_REGION_ANCHORS)
            g = SIMULATED_REGION_ANCHORS[idx]
        return GeoLookupResult(
            ip_address=ip_str,
            is_private=_is_non_public_ip(ip_str),
            is_simulated=True,
            country_code=g["cc"],
            country_name=g["country"],
            city=f"{g['city']} (Simulated)",
            region=g["region"],
            latitude=g["lat"],
            longitude=g["lon"],
            provider="simulated_demo",
        )

    # Live Mode: check cache first
    cached = db.get(GeolocationCache, ip_str)
    if cached is not None and cached.expires_at > now and not cached.is_simulated:
        return GeoLookupResult(
            ip_address=ip_str,
            is_private=cached.is_private,
            is_simulated=False,
            country_code=cached.country_code,
            country_name=cached.country_name,
            city=cached.city,
            region=cached.region,
            latitude=cached.latitude,
            longitude=cached.longitude,
            provider=cached.provider,
        )

    is_priv = _is_non_public_ip(ip_str)
    if is_priv:
        res = GeoLookupResult(
            ip_address=ip_str,
            is_private=True,
            is_simulated=False,
            country_code=None,
            country_name=None,
            city=None,
            region=None,
            latitude=None,
            longitude=None,
            provider="private_ip",
        )
    else:
        mmdb_res = _try_local_mmdb(ip_str)
        res = mmdb_res or GeoLookupResult(
            ip_address=ip_str,
            is_private=False,
            is_simulated=False,
            country_code=None,
            country_name=None,
            city=None,
            region=None,
            latitude=None,
            longitude=None,
            provider="offline_unavailable",
        )

    ttl = timedelta(hours=get_settings().geoip_cache_ttl_hours)
    if cached is None:
        db.add(
            GeolocationCache(
                ip_address=ip_str,
                is_private=res.is_private,
                is_simulated=False,
                country_code=res.country_code,
                country_name=res.country_name,
                city=res.city,
                region=res.region,
                latitude=res.latitude,
                longitude=res.longitude,
                provider=res.provider,
                expires_at=now + ttl,
                updated_at=now,
            )
        )
    else:
        cached.is_private = res.is_private
        cached.country_code = res.country_code
        cached.country_name = res.country_name
        cached.city = res.city
        cached.region = res.region
        cached.latitude = res.latitude
        cached.longitude = res.longitude
        cached.provider = res.provider
        cached.expires_at = now + ttl
        cached.updated_at = now
    db.flush()
    return res
