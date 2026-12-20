"""SOCMind AI 6.0 — Advanced Network Access Control regression tests."""
from __future__ import annotations

import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import (
    InfraAsset,
    NetworkControlCommand,
    NetworkDevice,
    User,
)
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from nac_edge_agent import AirtelAAP4221ZYDiscoveryAdapter, validate_origin


@pytest.fixture
def nac_lab(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'nac.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SEED_ADMIN_HANDLE", "admin")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "LocalNac!60pass")
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(url)
    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
        router_asset = InfraAsset(name="Airtel AAP4221ZY Test", asset_type="router", target="192.168.1.1", data_mode="live")
        db.add(router_asset)
        db.flush()
        gateway = NetworkDevice(
            asset_id=router_asset.id,
            mac_address="aa:bb:cc:00:00:01",
            ip_address="192.168.1.1",
            hostname="Gateway Router (Golu)",
            status="online",
            is_known=True,
        )
        workstation = NetworkDevice(
            asset_id=router_asset.id,
            mac_address="aa:bb:cc:00:00:02",
            ip_address="192.168.1.8",
            hostname="kali-workstation",
            status="online",
            is_known=True,
            metadata_json={"is_collector": True},
        )
        test_phone = NetworkDevice(
            asset_id=router_asset.id,
            mac_address="aa:bb:cc:00:00:99",
            ip_address="192.168.1.42",
            hostname="owner-test-phone",
            status="online",
            is_known=True,
        )
        db.add_all([gateway, workstation, test_phone])
        db.add(User(handle="viewer60", password_hash=hash_password("Viewer!60pass"), role="viewer", active=True))
        db.flush()
        ids = {
            "asset_id": str(router_asset.id),
            "gateway_id": str(gateway.id),
            "workstation_id": str(workstation.id),
            "phone_id": str(test_phone.id),
        }
    with TestClient(app) as client:
        r = client.post("/api/v1/session/login", json={"handle": "admin", "password": "LocalNac!60pass"})
        assert r.status_code == 200
        csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
        cr = client.post(
            "/api/v1/infra/collectors",
            headers=csrf,
            json={"name": "nac-edge-test", "collector_type": "network", "asset_id": ids["asset_id"]},
        )
        assert cr.status_code == 201
        yield client, ids, csrf, cr.json()["token"]
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path / 'unused.db'}")


def test_nac_defaults_and_honest_unsupported_gate(nac_lab):
    c, ids, csrf, _ = nac_lab
    ov = c.get("/api/v1/nac/overview", params={"asset_id": ids["asset_id"], "data_mode": "live"})
    assert ov.status_code == 200
    data = ov.json()
    assert data["auto_block_enabled"] is False
    assert all(cap["status"] == "pending_discovery" for cap in data["capabilities"])

    # Missing explicit confirmation rejected
    r = c.post(
        "/api/v1/nac/commands",
        headers=csrf,
        json={"asset_id": ids["asset_id"], "device_id": ids["phone_id"], "action": "block", "confirm": False},
    )
    assert r.status_code == 422

    # Unsupported / pending_discovery capability refuses to queue or simulate success
    r = c.post(
        "/api/v1/nac/commands",
        headers=csrf,
        json={"asset_id": ids["asset_id"], "device_id": ids["phone_id"], "action": "block", "confirm": True},
    )
    assert r.status_code == 409
    assert r.json()["code"] == "UNSUPPORTED_CAPABILITY"

    # Gateway and monitoring workstation are auto-protected and cannot be blocked
    for protected_id in (ids["gateway_id"], ids["workstation_id"]):
        r = c.post(
            "/api/v1/nac/commands",
            headers=csrf,
            json={"asset_id": ids["asset_id"], "device_id": protected_id, "action": "block", "confirm": True},
        )
        assert r.status_code == 403
        assert r.json()["code"] == "PROTECTED_DEVICE"

        pr = c.patch(
            f"/api/v1/nac/devices/{protected_id}/protection",
            headers=csrf,
            json={"protected": False},
        )
        assert pr.status_code == 403


def test_nac_command_lifecycle_nonce_expiry_and_rollback(nac_lab):
    c, ids, csrf, token = nac_lab
    col_h = {"X-Collector-Token": token}

    # Edge reports verified capability (simulated strictly in isolated unit test)
    cr = c.post(
        "/api/v1/nac/edge/capabilities",
        headers=col_h,
        json={
            "asset_id": ids["asset_id"],
            "capabilities": [{"capability_key": "device_block", "status": "supported", "evidence_note": "Unit test fixture"}],
        },
    )
    assert cr.status_code == 200

    # Wrong asset scope rejected
    assert c.post("/api/v1/nac/edge/poll", headers=col_h, json={"asset_id": str(uuid.uuid4())}).status_code == 403

    # Admin queues verified block with explicit confirmation
    q = c.post(
        "/api/v1/nac/commands",
        headers=csrf,
        json={"asset_id": ids["asset_id"], "device_id": ids["phone_id"], "action": "block", "confirm": True},
    )
    assert q.status_code == 201
    cmd_id = q.json()["id"]

    # Outbound edge agent polls command
    polled = c.post("/api/v1/nac/edge/poll", headers=col_h, json={"asset_id": ids["asset_id"]}).json()["command"]
    assert polled["id"] == cmd_id
    nonce = polled["nonce"]

    # Bad nonce rejected (replay protection)
    bad = c.post(
        "/api/v1/nac/edge/report",
        headers=col_h,
        json={"asset_id": ids["asset_id"], "command_id": cmd_id, "nonce": "0" * 48, "status": "verified"},
    )
    assert bad.status_code == 403

    # Valid verified report updates device access state & history
    ok = c.post(
        "/api/v1/nac/edge/report",
        headers=col_h,
        json={"asset_id": ids["asset_id"], "command_id": cmd_id, "nonce": nonce, "status": "verified", "verification_note": "MAC confirmed in deny list"},
    )
    assert ok.status_code == 200

    # Duplicate report rejected
    dup = c.post(
        "/api/v1/nac/edge/report",
        headers=col_h,
        json={"asset_id": ids["asset_id"], "command_id": cmd_id, "nonce": nonce, "status": "verified"},
    )
    assert dup.status_code == 409

    ov = c.get("/api/v1/nac/overview", params={"asset_id": ids["asset_id"], "data_mode": "live"}).json()
    phone = next(d for d in ov["devices"] if d["id"] == ids["phone_id"])
    assert phone["access_state"] == "blocked"

    # Rollback restores previous_state ('allowed')
    rb = c.post(f"/api/v1/nac/commands/{cmd_id}/rollback", headers=csrf)
    assert rb.status_code == 201
    rb_polled = c.post("/api/v1/nac/edge/poll", headers=col_h, json={"asset_id": ids["asset_id"]}).json()["command"]
    assert rb_polled["action"] == "rollback"
    c.post(
        "/api/v1/nac/edge/report",
        headers=col_h,
        json={"asset_id": ids["asset_id"], "command_id": rb_polled["id"], "nonce": rb_polled["nonce"], "status": "verified"},
    )
    ov2 = c.get("/api/v1/nac/overview", params={"asset_id": ids["asset_id"], "data_mode": "live"}).json()
    phone2 = next(d for d in ov2["devices"] if d["id"] == ids["phone_id"])
    assert phone2["access_state"] == "allowed"

    hist = c.get(f"/api/v1/nac/devices/{ids['phone_id']}/history").json()["items"]
    assert len(hist) == 2

    # Viewer cannot access live NAC or queue commands
    c.cookies.clear()
    lv = c.post("/api/v1/session/login", json={"handle": "viewer60", "password": "Viewer!60pass"})
    assert lv.status_code == 200
    assert c.get("/api/v1/nac/overview", params={"data_mode": "live"}).status_code == 403
    assert c.post(
        "/api/v1/nac/commands",
        headers={"X-CSRF-Token": lv.json()["csrf_token"]},
        json={"asset_id": ids["asset_id"], "device_id": ids["phone_id"], "action": "block", "confirm": True},
    ).status_code == 403


def test_nac_edge_agent_guards():
    assert validate_origin("http://127.0.0.1:18159", local_test=True) == "http://127.0.0.1:18159"
    assert validate_origin("https://52.184.97.227.sslip.io", allowed_origin="https://52.184.97.227.sslip.io") == "https://52.184.97.227.sslip.io"
    with pytest.raises(ValueError):
        validate_origin("https://52.184.97.227.sslip.io")
    with pytest.raises(ValueError):
        validate_origin("http://52.184.97.227.sslip.io", local_test=True)
    adapter = AirtelAAP4221ZYDiscoveryAdapter()
    assert adapter.execute_and_verify({"action": "block", "mac_address": "aa:bb:cc:00:00:99"}, allow_live_writes=False).status == "rejected"
    assert adapter.execute_and_verify({"action": "block", "mac_address": "aa:bb:cc:00:00:99"}, allow_live_writes=True).status == "unsupported"
