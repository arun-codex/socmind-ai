"""SOCMind AI 4.14 — Threat Map API, GeoIP privacy, filtering, RBAC, and demo/live isolation tests."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.geoip import _is_non_public_ip, resolve_ip_location
from socmind_service.main import app
from socmind_service.models import Alert, Asset, Incident, LogSource, User
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data


@pytest.fixture()
def tm_client(tmp_path: Path):
    db_file = tmp_path / "threat_map_414.db"
    old_env = {
        k: os.environ.get(k)
        for k in ("DATABASE_URL", "ENVIRONMENT", "COOKIE_SECURE", "SEED_ADMIN_HANDLE", "SEED_ADMIN_PASSWORD", "GEOIP_DB_PATH")
    }
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ENVIRONMENT"] = "development"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["SEED_ADMIN_HANDLE"] = "admin"
    os.environ["SEED_ADMIN_PASSWORD"] = "AdminStrong!Pass414"
    os.environ["GEOIP_DB_PATH"] = ""
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")
    Base.metadata.create_all(get_engine())

    now = datetime.now(timezone.utc)
    with session_scope() as db:
        ensure_seed_data(db)
        if db.query(User).filter_by(handle="viewer414").first() is None:
            db.add(User(handle="viewer414", password_hash=hash_password("ViewerStrong!Pass414"), role="viewer", active=True))
        admin_user = db.query(User).filter_by(handle="admin").first()
        src = LogSource(name="src-414", source_type="synthetic", data_mode="demo", enabled=True, created_by=admin_user.id)
        live_src = LogSource(name="live-414", source_type="synthetic", data_mode="live", enabled=True, created_by=admin_user.id)
        db.add_all([src, live_src])
        db.flush()
        for ref, crit in (("payroll", True), ("portal", False)):
            if db.get(Asset, ref) is None:
                db.add(Asset(asset_ref=ref, critical=crit))
        inc = Incident(title="Inc 414", owner_id=admin_user.id, state="open")
        db.add(inc)
        db.flush()

        # Demo alerts with RFC 5737 IPs mapped deterministically in SIMULATED_DEMO_GEO
        db.add(Alert(
            source_id=src.id, data_mode="demo", window_start=now - timedelta(minutes=10),
            source_ip="192.0.2.10", asset_ref="payroll", rule_ids=["R1", "R3"], rule_version="v1",
            rule_points=85, risk=85, critical_snapshot=True, facts={"attempts": 6, "secret_token": "MUST_REDACT"},
            state="new", incident_id=inc.id, owner_id=admin_user.id,
        ))
        db.add(Alert(
            source_id=src.id, data_mode="demo", window_start=now - timedelta(hours=2),
            source_ip="192.0.2.20", asset_ref="portal", rule_ids=["R1"], rule_version="v1",
            rule_points=45, risk=45, critical_snapshot=False, facts={"attempts": 5},
            state="new",
        ))
        # Live alert with private IP (must NOT get fake coordinates!)
        db.add(Alert(
            source_id=live_src.id, data_mode="live", window_start=now - timedelta(minutes=5),
            source_ip="10.0.0.55", asset_ref="payroll", rule_ids=["R2"], rule_version="v1",
            rule_points=90, risk=90, critical_snapshot=True, facts={"spray": True},
            state="new",
        ))
        db.commit()

    with TestClient(app) as client:
        yield client

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    get_settings.cache_clear()
    configure_database(os.environ.get("DATABASE_URL", "sqlite:///./socmind_dev.db"))


def test_private_reserved_doc_ips_rejected_in_live_mode(tm_client: TestClient):
    for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.10", "169.254.1.1", "192.0.2.10", "198.51.100.5", "203.0.113.8", "::1", "2001:db8::1"):
        assert _is_non_public_ip(ip) is True, ip
    assert _is_non_public_ip("8.8.8.8") is False

    with session_scope() as db:
        res = resolve_ip_location(db, "192.0.2.10", data_mode="live")
        assert res.is_private is True
        assert res.is_simulated is False
        assert res.latitude is None and res.longitude is None
        assert res.provider == "private_ip"


def test_threat_map_viewer_blocked_in_live_mode(tm_client: TestClient):
    r = tm_client.post("/api/v1/session/login", json={"handle": "viewer414", "password": "ViewerStrong!Pass414"})
    assert r.status_code == 200
    assert tm_client.get("/api/v1/threat-map?data_mode=live").status_code == 403
    assert tm_client.get("/api/v1/geoip/8.8.8.8?data_mode=live").status_code == 403
    assert tm_client.get("/api/v1/threat-map?data_mode=demo").status_code == 200


def test_threat_map_demo_filters_sanitization_and_live_isolation(tm_client: TestClient):
    r = tm_client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass414"})
    assert r.status_code == 200

    # Demo mode overview + sanitization
    demo = tm_client.get("/api/v1/threat-map?data_mode=demo").json()
    assert demo["summary"]["total_alerts"] == 2
    assert demo["summary"]["geolocated_alerts"] == 2
    assert demo["summary"]["countries_represented"] == 2
    assert demo["summary"]["monitored_assets"] == 2
    assert len(demo["arcs"]) == 2
    assert len(demo["destination_assets"]) == 2
    assert len(demo["history"]) >= 1
    assert any(m["facts"].get("attempts") == 6 for m in demo["markers"])
    # Ensure secret_token stripped from facts
    for m in demo["markers"]:
        assert "secret_token" not in m["facts"]

    # Country filter
    de_only = tm_client.get("/api/v1/threat-map?data_mode=demo&country=DE").json()
    assert de_only["summary"]["geolocated_alerts"] == 1
    assert de_only["markers"][0]["source_ip"] == "192.0.2.10"

    # Category filter
    ssh_only = tm_client.get("/api/v1/threat-map?data_mode=demo&category=ssh_brute_force").json()
    assert ssh_only["summary"]["geolocated_alerts"] == 1
    assert ssh_only["markers"][0]["source_ip"] == "192.0.2.20"

    # Live mode: private IP must stay unlocated with 0 arcs and 0 simulated markers
    live = tm_client.get("/api/v1/threat-map?data_mode=live").json()
    assert live["summary"]["total_alerts"] == 1
    assert live["summary"]["geolocated_alerts"] == 0
    assert live["summary"]["unlocated_events"] == 1
    assert live["arcs"] == []
    assert live["destination_assets"] == []
    assert len(live["unlocated_feed"]) == 1
    assert live["unlocated_feed"][0]["is_simulated"] is False
    assert live["unlocated_feed"][0]["source_ip"] == "10.0.0.55"
    assert live["geoip_status"]["disclaimer"].startswith("IP geolocation is approximate")
