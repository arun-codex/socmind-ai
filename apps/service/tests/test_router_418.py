"""SOCMind AI 4.18 — Router Intelligence API, collector scope, counter reset, and deduplication tests."""

from __future__ import annotations

import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import InfraAsset, InfraCollector, User
from socmind_service.routes_router import compute_rate_kbps
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data


@pytest.fixture()
def rtr_client(tmp_path: Path):
    db_file = tmp_path / "router_418.db"
    old_env = {k: os.environ.get(k) for k in ("DATABASE_URL", "ENVIRONMENT", "COOKIE_SECURE", "SEED_ADMIN_HANDLE", "SEED_ADMIN_PASSWORD")}
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ENVIRONMENT"] = "development"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["SEED_ADMIN_HANDLE"] = "admin"
    os.environ["SEED_ADMIN_PASSWORD"] = "AdminStrong!Pass418"
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")
    Base.metadata.create_all(get_engine())

    with session_scope() as db:
        ensure_seed_data(db)
        if db.query(User).filter_by(handle="viewer418").first() is None:
            db.add(User(handle="viewer418", password_hash=hash_password("ViewerStrong!Pass418"), role="viewer", active=True))
        a1 = InfraAsset(name="Router Primary", asset_type="router", target="192.168.1.1", data_mode="live", status="unknown")
        a2 = InfraAsset(name="Router Secondary", asset_type="router", target="192.168.2.1", data_mode="live", status="unknown")
        db.add_all([a1, a2])
        db.commit()
        ctx = {"a1": str(a1.id), "a2": str(a2.id)}

    with TestClient(app) as client:
        yield client, ctx

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    get_settings.cache_clear()
    configure_database(os.environ.get("DATABASE_URL", "sqlite:///./socmind_dev.db"))


def test_counter_reset_and_rate_calculation():
    assert compute_rate_kbps(1000, 11000, 10.0) == 8.0
    assert compute_rate_kbps(50000, 1000, 10.0) is None  # counter reset returns None, never negative/spike
    assert compute_rate_kbps(None, 1000, 10.0) is None
    assert compute_rate_kbps(1000, 2000, 0.0) is None


def test_router_ingest_scope_dedup_reboot_and_viewer_block(rtr_client):
    client, ctx = rtr_client
    t1 = datetime.now(timezone.utc) - timedelta(seconds=60)
    t2 = t1 + timedelta(seconds=30)

    # Enroll collector via real API endpoint
    lg = client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass418"})
    assert lg.status_code == 200
    csrf = lg.json()["csrf_token"]
    tok_r = client.post(
        "/api/v1/infra/collectors",
        headers={"X-CSRF-Token": csrf},
        json={"name": "rtr-col-418", "collector_type": "network", "asset_id": ctx["a1"]},
    )
    assert tok_r.status_code in (200, 201), tok_r.text
    ctx["tok"] = tok_r.json().get("token") or tok_r.json().get("enrollment_token")

    # Cross-asset rejected with 403
    bad = client.post(
        "/api/v1/infra/ingest/router",
        headers={"X-Collector-Token": ctx["tok"]},
        json={"asset_id": ctx["a2"], "recorded_at": t1.isoformat()},
    )
    assert bad.status_code == 403

    # Cycle 1: dual-stack IPv4 + IPv6 for SAME MAC + cellular + radios
    r1 = client.post(
        "/api/v1/infra/ingest/router",
        headers={"X-Collector-Token": ctx["tok"]},
        json={
            "asset_id": ctx["a1"],
            "recorded_at": t1.isoformat(),
            "model": "Airtel AAP4221ZY (Test Fixture)",
            "firmware": "1.0-test",
            "uptime_seconds": 3600,
            "cpu_percent": 22.5,
            "memory_percent": 48.0,
            "wan_up": True,
            "wan_rx_bytes": 1_000_000,
            "wan_tx_bytes": 500_000,
            "radios": {"2g": {"enabled": True, "channel": 6}, "5g": {"enabled": True, "channel": 36}},
            "cellular": {"network_type": "5G", "rsrp_dbm": -88, "sinr_db": 18},
            "capabilities": {"router_auth_session": True, "cpu_memory": True, "wan_counters": True, "client_inventory": True, "radios_2g_5g": True, "cellular_5g": True},
            "devices": [
                {"mac_address": "aa:bb:cc:dd:ee:01", "ip_address": "192.168.1.50", "connection_type": "wifi_5g", "status": "online"},
                {"mac_address": "AA:BB:CC:DD:EE:01", "ip_address": "2401:db8::50", "connection_type": "wifi_5g", "status": "online"},
            ],
            "security_events": [
                {"timestamp": t1.isoformat(), "severity": "medium", "category": "admin_login_failed", "summary": "Test failed login", "event_key": "ev-001"}
            ],
        },
    )
    assert r1.status_code == 200, r1.text
    assert r1.json()["new_devices"] == 1  # deduplicated dual-stack!

    # Cycle 2: 30s later, uptime dropped (reboot) + 125 KB downloaded (~33.33 kbps)
    r2 = client.post(
        "/api/v1/infra/ingest/router",
        headers={"X-Collector-Token": ctx["tok"]},
        json={
            "asset_id": ctx["a1"],
            "recorded_at": t2.isoformat(),
            "capabilities": {"router_auth_session": True},
            "uptime_seconds": 120,
            "wan_up": True,
            "wan_rx_bytes": 1_125_000,
            "wan_tx_bytes": 500_000,
        },
    )
    assert r2.status_code == 200, r2.text
    assert r2.json()["wan_download_kbps"] == pytest.approx(33.33, rel=1e-2)

    # Viewer blocked from live router APIs
    client.post("/api/v1/session/login", json={"handle": "viewer418", "password": "ViewerStrong!Pass418"})
    assert client.get("/api/v1/infra/router/status?data_mode=live").status_code == 403
    assert client.get("/api/v1/infra/router/devices?data_mode=live").status_code == 403

    # Admin sees status, devices, capabilities, metrics, and reboot/security events
    client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass418"})
    st = client.get("/api/v1/infra/router/status?data_mode=live").json()
    assert st["authenticated"] is True
    assert st["router_info"]["model"] == "Airtel AAP4221ZY (Test Fixture)"

    devs = client.get("/api/v1/infra/router/devices?data_mode=live").json()
    assert devs["total"] == 1
    assert devs["items"][0]["ip_address"] == "192.168.1.50"
    assert "2401:db8::50" in devs["items"][0]["ipv6_addresses"]

    evs = client.get("/api/v1/infra/router/events?data_mode=live").json()["items"]
    assert any(e["incident_type"] == "router_reboot" for e in evs)
    assert any(e["incident_type"].startswith("router_sec_") for e in evs)
    assert any(e["incident_type"].startswith("new_device_") for e in evs)

