"""Tests for SOCMind AI 4.0 — Unified Live Infrastructure Monitoring (Phases 4.1–4.4)."""

from __future__ import annotations

import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import Alert, Event
from socmind_service.security import rate_limiter
from socmind_service.seed import ensure_seed_data


@pytest.fixture()
def infra_client(tmp_path: Path):
    db_file = tmp_path / "socmind_p4_test.db"
    old_env = {
        "DATABASE_URL": os.environ.get("DATABASE_URL"),
        "ENVIRONMENT": os.environ.get("ENVIRONMENT"),
        "COOKIE_SECURE": os.environ.get("COOKIE_SECURE"),
        "SEED_ADMIN_HANDLE": os.environ.get("SEED_ADMIN_HANDLE"),
        "SEED_ADMIN_PASSWORD": os.environ.get("SEED_ADMIN_PASSWORD"),
    }
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ENVIRONMENT"] = "development"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["SEED_ADMIN_HANDLE"] = "admin"
    os.environ["SEED_ADMIN_PASSWORD"] = "AdminStrong!Pass99"
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")

    engine = get_engine()
    Base.metadata.create_all(engine)
    with session_scope() as db:
        ensure_seed_data(db)

    with TestClient(app) as client:
        yield client

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    get_settings.cache_clear()
    configure_database(os.environ.get("DATABASE_URL", "sqlite:///./socmind_dev.db"))


def _login_admin(client: TestClient) -> dict[str, str]:
    r = client.post(
        "/api/v1/session/login",
        json={"handle": "admin", "password": "AdminStrong!Pass99"},
    )
    assert r.status_code == 200, r.text
    csrf = r.json()["csrf_token"]
    return {"X-CSRF-Token": csrf}


def test_infra_overview_assets_collector_auth_and_idempotency(infra_client: TestClient):
    headers = _login_admin(infra_client)

    # Overview starts clean with zero fake data and gemini_external_telemetry_allowed=False
    ov = infra_client.get("/api/v1/infra/overview?data_mode=live")
    assert ov.status_code == 200
    assert ov.json()["total_assets"] == 0
    assert ov.json()["gemini_external_telemetry_allowed"] is False

    # Create a VM asset
    r_vm = infra_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "socmind-server", "asset_type": "vm", "target": "52.184.97.227", "data_mode": "live"},
    )
    assert r_vm.status_code == 201, r_vm.text
    vm_id = r_vm.json()["id"]

    # Create collector token (shown once)
    r_col = infra_client.post(
        "/api/v1/infra/collectors",
        headers=headers,
        json={"name": "azure-vm-col", "collector_type": "vm", "asset_id": vm_id},
    )
    assert r_col.status_code == 201, r_col.text
    col_id = r_col.json()["id"]
    token = r_col.json()["token"]
    assert token.startswith("smc_")

    # Missing or wrong collector token rejected
    assert infra_client.post("/api/v1/infra/collectors/heartbeat", json={}).status_code == 401
    assert (
        infra_client.post(
            "/api/v1/infra/collectors/heartbeat",
            headers={"X-Collector-Token": "smc_invalid"},
            json={},
        ).status_code
        == 401
    )

    # Valid heartbeat succeeds
    hb = infra_client.post(
        "/api/v1/infra/collectors/heartbeat",
        headers={"X-Collector-Token": token},
        json={"version": "4.0.0", "capabilities": {"vm": True, "docker": True}},
    )
    assert hb.status_code == 200, hb.text

    now = datetime.now(timezone.utc)
    # Ingest metrics (high CPU opens operational incident) + verify idempotency
    payload = {
        "metrics": [
            {
                "asset_id": vm_id,
                "metric_name": "cpu_percent",
                "metric_value": 94.5,
                "unit": "%",
                "recorded_at": now.isoformat(),
                "idempotency_key": f"cpu-high-{uuid.uuid4().hex}",
            }
        ]
    }
    r1 = infra_client.post("/api/v1/infra/ingest/metrics", headers={"X-Collector-Token": token}, json=payload)
    assert r1.status_code == 200 and r1.json() == {"accepted": 1, "duplicates": 0}
    r2 = infra_client.post("/api/v1/infra/ingest/metrics", headers={"X-Collector-Token": token}, json=payload)
    assert r2.status_code == 200 and r2.json() == {"accepted": 0, "duplicates": 1}

    # Operational incident opened, auth events/alerts untouched (0 false positives)
    incs = infra_client.get("/api/v1/infra/incidents?status=open").json()["items"]
    assert any(i["incident_type"] == "high_cpu_percent" for i in incs)
    with session_scope() as db:
        assert db.query(Event).count() == 0
        assert db.query(Alert).count() == 0

    # Normal CPU resolves incident
    r3 = infra_client.post(
        "/api/v1/infra/ingest/metrics",
        headers={"X-Collector-Token": token},
        json={
            "metrics": [
                {
                    "asset_id": vm_id,
                    "metric_name": "cpu_percent",
                    "metric_value": 24.0,
                    "unit": "%",
                    "recorded_at": (now + timedelta(seconds=10)).isoformat(),
                    "idempotency_key": f"cpu-norm-{uuid.uuid4().hex}",
                }
            ]
        },
    )
    assert r3.status_code == 200
    assert len(infra_client.get("/api/v1/infra/incidents?status=open").json()["items"]) == 0

    # Future timestamp rejected
    r_future = infra_client.post(
        "/api/v1/infra/ingest/metrics",
        headers={"X-Collector-Token": token},
        json={
            "metrics": [
                {
                    "asset_id": vm_id,
                    "metric_name": "cpu_percent",
                    "metric_value": 10.0,
                    "unit": "%",
                    "recorded_at": (now + timedelta(days=2)).isoformat(),
                    "idempotency_key": f"cpu-fut-{uuid.uuid4().hex}",
                }
            ]
        },
    )
    assert r_future.status_code == 422

    # Docker ingestion: unhealthy opens incident, healthy resolves it
    rd1 = infra_client.post(
        "/api/v1/infra/ingest/docker",
        headers={"X-Collector-Token": token},
        json={
            "asset_id": vm_id,
            "recorded_at": now.isoformat(),
            "containers": [
                {
                    "container_id": "abc123456789",
                    "container_name": "socmind-ai-api-1",
                    "image": "socmind-api",
                    "state": "exited",
                    "health_status": "unhealthy",
                    "restart_count": 3,
                    "idempotency_key": f"dk-1-{uuid.uuid4().hex}",
                }
            ],
        },
    )
    assert rd1.status_code == 200 and rd1.json()["accepted"] == 1
    assert len(infra_client.get("/api/v1/infra/docker/containers").json()["items"]) == 1
    # Navigation in Demo must not return snapshots, collectors or incidents from Live.
    for route in ("docker/containers", "collectors", "timeline"):
        response = infra_client.get(f"/api/v1/infra/{route}?data_mode=demo")
        assert response.status_code == 200
        assert response.json()["items"] == []
    for mode, expected in (("demo", 0), ("live", 1)):
        response = infra_client.get(f"/api/v1/infra/overview?data_mode={mode}")
        assert response.status_code == 200
        assert response.json()["collectors_total"] == expected

    assert len(infra_client.get("/api/v1/infra/incidents?status=open").json()["items"]) == 1

    # Revoked collector token rejected immediately
    rev = infra_client.post(f"/api/v1/infra/collectors/{col_id}/revoke", headers=headers)
    assert rev.status_code == 200 and rev.json()["active"] is False
    assert (
        infra_client.post("/api/v1/infra/collectors/heartbeat", headers={"X-Collector-Token": token}, json={}).status_code
        == 401
    )


def test_website_ssrf_guard_and_retention(infra_client: TestClient):
    headers = _login_admin(infra_client)

    r_site = infra_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "local-ssrf", "asset_type": "website", "target": "http://127.0.0.1:8000/api/v1/health"},
    )
    assert r_site.status_code == 201
    site_id = r_site.json()["id"]

    # SSRF guard must block loopback
    probe = infra_client.post(f"/api/v1/infra/websites/{site_id}/check", headers=headers)
    assert probe.status_code == 422
    assert probe.json()["code"] == "UNSAFE_TARGET_URL"

    # Website listing shows honest analytics_available=False
    ws = infra_client.get("/api/v1/infra/websites?data_mode=live").json()["items"]
    assert len(ws) == 1
    assert ws[0]["analytics_available"] is False

    # Retention prune succeeds
    pr = infra_client.post("/api/v1/infra/retention/prune?days=30", headers=headers)
    assert pr.status_code == 200
    assert "metrics_deleted" in pr.json()


def test_collector_offline_buffer():
    collector_dir = Path(__file__).resolve().parents[3] / "collector"
    sys.path.insert(0, str(collector_dir))
    try:
        import socmind_collector as col

        with tempfile.TemporaryDirectory() as td:
            buf = col.OfflineBuffer(Path(td) / "buf.jsonl", max_items=2)
            buf.append("/a", {"n": 1})
            buf.append("/b", {"n": 2})
            buf.append("/c", {"n": 3})
            assert len(buf.read_all()) == 2
            sent: list[str] = []
            buf.flush(lambda ep, _pl: sent.append(ep) or True)
            assert sent == ["/b", "/c"]
            assert buf.read_all() == []
    finally:
        sys.path.remove(str(collector_dir))
