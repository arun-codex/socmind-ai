"""SOCMind AI 5.2 — Source-aware partial merge, separate timestamps, occurrence counting, and persistent mode tests."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import InfraAsset, User
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data


@pytest.fixture()
def r52_client(tmp_path: Path):
    db_file = tmp_path / "router_52.db"
    old_env = {k: os.environ.get(k) for k in ("DATABASE_URL", "ENVIRONMENT", "COOKIE_SECURE", "SEED_ADMIN_HANDLE", "SEED_ADMIN_PASSWORD")}
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ENVIRONMENT"] = "development"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["SEED_ADMIN_HANDLE"] = "admin"
    os.environ["SEED_ADMIN_PASSWORD"] = "AdminStrong!Pass52"
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")
    Base.metadata.create_all(get_engine())

    with session_scope() as db:
        ensure_seed_data(db)
        if db.query(User).filter_by(handle="viewer52").first() is None:
            db.add(User(handle="viewer52", password_hash=hash_password("ViewerStrong!Pass52"), role="viewer", active=True))
        a = InfraAsset(name="Airtel AAP4221ZY", asset_type="router", target="192.168.1.1", data_mode="live", status="unknown")
        db.add(a)
        db.commit()
        aid = str(a.id)

    with TestClient(app) as client:
        yield client, aid

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    get_settings.cache_clear()
    configure_database(os.environ.get("DATABASE_URL", "sqlite:///./socmind_dev.db"))


def test_syslog_never_overwrites_polling_metrics_and_tracks_occurrences(r52_client):
    client, aid = r52_client
    lg = client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass52"})
    assert lg.status_code == 200
    csrf = lg.json()["csrf_token"]
    tok = client.post(
        "/api/v1/infra/collectors",
        headers={"X-CSRF-Token": csrf},
        json={"name": "rtr-52", "collector_type": "network", "asset_id": aid},
    ).json()["token"]

    t1 = datetime.now(timezone.utc) - timedelta(seconds=90)
    t2 = t1 + timedelta(seconds=30)

    # A generic collector request must not mark router polling as authenticated.
    heartbeat = client.post(
        "/api/v1/infra/ingest/router", headers={"X-Collector-Token": tok},
        json={"asset_id": aid, "recorded_at": t1.isoformat(), "source": "router_collector",
              "capabilities": {"router_auth_session": True}},
    )
    assert heartbeat.status_code == 422
    assert client.get("/api/v1/infra/router/status?data_mode=live").json()["authenticated"] is False

    # 1. Authenticated polling writes rich router metrics
    r1 = client.post(
        "/api/v1/infra/ingest/router",
        headers={"X-Collector-Token": tok},
        json={
            "asset_id": aid,
            "recorded_at": t1.isoformat(),
            "source": "router_collector",
            "capabilities": {"router_auth_session": True},
            "model": "Airtel AAP4221ZY",
            "firmware": "v5.2",
            "uptime_seconds": 7200,
            "cpu_percent": 31.5,
            "memory_percent": 52.0,
            "wan_up": True,
            "radios": {"2g": {"enabled": True, "channel": 6}, "5g": {"enabled": True, "channel": 36}},
            "cellular": {"network_type": "5G", "rsrp_dbm": -84, "sinr_db": 21},
        },
    )
    assert r1.status_code == 200

    malicious_mix = client.post(
        "/api/v1/infra/ingest/router", headers={"X-Collector-Token": tok},
        json={"asset_id": aid, "recorded_at": t2.isoformat(), "source": "direct_syslog",
              "cpu_percent": 99, "capabilities": {"router_auth_session": True}},
    )
    assert malicious_mix.status_code == 422

    # 2. Direct Syslog push with NO metrics arrives twice with same event_key
    for offset in (0, 10):
        rs = client.post(
            "/api/v1/infra/ingest/router",
            headers={"X-Collector-Token": tok},
            json={
                "asset_id": aid,
                "recorded_at": (t2 + timedelta(seconds=offset)).isoformat(),
                "source": "direct_syslog",
                "security_events": [
                    {
                        "timestamp": (t2 + timedelta(seconds=offset)).isoformat(),
                        "severity": "medium",
                        "category": "firewall",
                        "summary": "iptables DROP test",
                        "event_key": "fw-drop-52",
                    }
                ],
            },
        )
        assert rs.status_code == 200

    st = client.get("/api/v1/infra/router/status?data_mode=live").json()
    assert st["authenticated"] is True
    assert st["router_info"]["cpu_percent"] == 31.5  # NOT wiped by Syslog!
    assert st["router_info"]["memory_percent"] == 52.0
    assert st["router_info"]["model"] == "Airtel AAP4221ZY"
    assert st["router_info"]["radios"]["5g"]["channel"] == 36
    assert st["router_info"]["cellular"]["rsrp_dbm"] == -84
    assert st["sources"]["syslog"]["events_total"] == 2
    assert st["sources"]["polling"]["last_received_at"] is not None
    assert st["sources"]["syslog"]["last_received_at"] is not None

    evs = client.get("/api/v1/infra/router/events?data_mode=live").json()["items"]
    fw_evs = [e for e in evs if e["event_category"] == "firewall"]
    assert len(fw_evs) == 1
    assert fw_evs[0]["occurrences"] == 2

    # Persistent integration mode API + RBAC
    pm = client.patch("/api/v1/infra/router/mode", headers={"X-CSRF-Token": csrf}, json={"integration_mode": "hybrid", "asset_id": aid})
    assert pm.status_code == 200 and pm.json()["integration_mode"] == "hybrid"
    assert client.get("/api/v1/infra/router/status?data_mode=live").json()["integration_mode"] == "hybrid"

    client.post("/api/v1/session/login", json={"handle": "viewer52", "password": "ViewerStrong!Pass52"})
    assert client.patch("/api/v1/infra/router/mode", json={"integration_mode": "syslog"}).status_code == 403

