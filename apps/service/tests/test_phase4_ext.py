"""Tests for SOCMind AI 4.0 — Phases 4.5 (Network), 4.6 (Endpoints), 4.7 (GitHub), and Metric Downsampling."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import InfraMetric
from socmind_service.security import rate_limiter
from socmind_service.seed import ensure_seed_data


@pytest.fixture()
def ext_client(tmp_path: Path):
    db_file = tmp_path / "socmind_p4ext.db"
    old_env = {k: os.environ.get(k) for k in (
        "DATABASE_URL", "ENVIRONMENT", "COOKIE_SECURE",
        "SEED_ADMIN_HANDLE", "SEED_ADMIN_PASSWORD",
        "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET",
    )}
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ENVIRONMENT"] = "development"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["SEED_ADMIN_HANDLE"] = "admin"
    os.environ["SEED_ADMIN_PASSWORD"] = "AdminStrong!Pass99"
    os.environ["GITHUB_TOKEN"] = ""
    os.environ["GITHUB_WEBHOOK_SECRET"] = "whsec_test_secret_12345"
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")

    Base.metadata.create_all(get_engine())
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


def _admin_headers(client: TestClient) -> dict[str, str]:
    r = client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass99"})
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"]}


def test_network_discovery_ack_and_downsampling(ext_client: TestClient):
    headers = _admin_headers(ext_client)
    r_net = ext_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "home-wifi", "asset_type": "router", "target": "192.168.1.1"},
    )
    assert r_net.status_code == 201
    asset_id = r_net.json()["id"]

    r_col = ext_client.post(
        "/api/v1/infra/collectors",
        headers=headers,
        json={"name": "wifi-col", "collector_type": "network", "asset_id": asset_id},
    )
    assert r_col.status_code == 201
    token = r_col.json()["token"]

    now = datetime.now(timezone.utc)
    ing = ext_client.post(
        "/api/v1/infra/ingest/network",
        headers={"X-Collector-Token": token},
        json={
            "asset_id": asset_id,
            "recorded_at": now.isoformat(),
            "gateway_up": True,
            "gateway_latency_ms": 4.2,
            "download_kbps": 1200.5,
            "upload_kbps": 300.1,
            "capabilities": {"neighbor_table": True, "snmpv3": False},
            "devices": [{"mac_address": "AA:BB:CC:DD:EE:01", "ip_address": "192.168.1.42", "hostname": "laptop"}],
        },
    )
    assert ing.status_code == 200
    assert ing.json() == {"new_devices": 1, "updated_devices": 0}

    devs = ext_client.get("/api/v1/infra/networks/devices").json()["items"]
    assert len(devs) == 1 and devs[0]["mac_address"] == "aa:bb:cc:dd:ee:01" and devs[0]["is_known"] is False

    # Acknowledge device as known
    ack = ext_client.post(f"/api/v1/infra/networks/devices/{devs[0]['id']}/ack", headers=headers)
    assert ack.status_code == 200 and ack.json()["is_known"] is True

    # Verify downsampled series endpoint returns real bucketed point
    ser = ext_client.get(
        f"/api/v1/infra/metrics/series?asset_id={asset_id}&metric_name=gateway_latency_ms&bucket_minutes=5"
    )
    assert ser.status_code == 200
    assert len(ser.json()["points"]) == 1
    assert ser.json()["points"][0]["avg"] == 4.2


def test_endpoint_events_separate_from_metrics(ext_client: TestClient):
    headers = _admin_headers(ext_client)
    r_ep = ext_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "kali-laptop", "asset_type": "endpoint", "target": "kali-host"},
    )
    asset_id = r_ep.json()["id"]
    token = ext_client.post(
        "/api/v1/infra/collectors",
        headers=headers,
        json={"name": "kali-col", "collector_type": "endpoint", "asset_id": asset_id},
    ).json()["token"]

    ev_key = f"ep-{uuid.uuid4().hex}"
    now = datetime.now(timezone.utc)
    payload = {
        "asset_id": asset_id,
        "events": [
            {
                "event_type": "ssh_auth",
                "severity": "medium",
                "summary": "Failed SSH login attempt",
                "source_ip": "198.51.100.12",
                "username": "root",
                "recorded_at": now.isoformat(),
                "idempotency_key": ev_key,
            }
        ],
    }
    r1 = ext_client.post("/api/v1/infra/ingest/endpoint-events", headers={"X-Collector-Token": token}, json=payload)
    assert r1.status_code == 200 and r1.json() == {"accepted": 1, "duplicates": 0}
    r2 = ext_client.post("/api/v1/infra/ingest/endpoint-events", headers={"X-Collector-Token": token}, json=payload)
    assert r2.status_code == 200 and r2.json() == {"accepted": 0, "duplicates": 1}

    # Strictly separate from infra_metrics
    with session_scope() as db:
        assert db.query(InfraMetric).count() == 0
    assert len(ext_client.get("/api/v1/infra/endpoints/events").json()["items"]) == 1


def test_github_status_unconfigured_sync_and_signed_webhook_replay(ext_client: TestClient):
    headers = _admin_headers(ext_client)
    st = ext_client.get("/api/v1/infra/github/status").json()
    assert st["token_configured"] is False
    assert st["webhook_secret_configured"] is True
    assert "whsec_test_secret_12345" not in json.dumps(st)

    r_repo = ext_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "socmind-ai", "asset_type": "github_repo", "target": "arun-codex/socmind-ai"},
    )
    repo_id = r_repo.json()["id"]
    # Honest 503 when GITHUB_TOKEN missing
    assert ext_client.post(f"/api/v1/infra/github/repos/{repo_id}/sync", headers=headers).status_code == 503

    body = json.dumps({"repository": {"full_name": "arun-codex/socmind-ai"}}).encode("utf-8")
    good_sig = "sha256=" + hmac.new(b"whsec_test_secret_12345", body, hashlib.sha256).hexdigest()

    # Bad signature rejected
    r_bad = ext_client.post(
        "/api/v1/infra/github/webhook",
        content=body,
        headers={"X-Hub-Signature-256": "sha256=bad", "X-GitHub-Event": "push", "X-GitHub-Delivery": "del-1"},
    )
    assert r_bad.status_code == 401

    # Valid delivery accepted, replay marked duplicate
    r_ok = ext_client.post(
        "/api/v1/infra/github/webhook",
        content=body,
        headers={"X-Hub-Signature-256": good_sig, "X-GitHub-Event": "push", "X-GitHub-Delivery": "del-1"},
    )
    assert r_ok.status_code == 200 and r_ok.json()["duplicate"] is False
    r_rep = ext_client.post(
        "/api/v1/infra/github/webhook",
        content=body,
        headers={"X-Hub-Signature-256": good_sig, "X-GitHub-Event": "push", "X-GitHub-Delivery": "del-1"},
    )
    assert r_rep.status_code == 200 and r_rep.json()["duplicate"] is True


def test_parse_ip_neigh_helper():
    collector_dir = Path(__file__).resolve().parents[3] / "collector"
    sys.path.insert(0, str(collector_dir))
    try:
        import network_collector as nc

        sample = (
            "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
            "192.168.1.99 dev wlan0 FAILED\n"
        )
        parsed = nc.parse_ip_neigh(sample)
        assert len(parsed) == 1
        assert parsed[0]["ip_address"] == "192.168.1.1"
        assert parsed[0]["mac_address"] == "aa:bb:cc:dd:ee:ff"
    finally:
        sys.path.remove(str(collector_dir))


def test_website_checks_history_and_unified_timeline(ext_client: TestClient):
    headers = _admin_headers(ext_client)
    site_id = ext_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "arunx.xyz", "asset_type": "website", "target": "https://arunx.xyz"},
    ).json()["id"]
    token = ext_client.post(
        "/api/v1/infra/collectors",
        headers=headers,
        json={"name": "probe-col", "collector_type": "website_probe", "asset_id": site_id},
    ).json()["token"]
    now = datetime.now(timezone.utc)
    r = ext_client.post(
        "/api/v1/infra/ingest/website-check",
        headers={"X-Collector-Token": token},
        json={
            "asset_id": site_id,
            "checked_at": now.isoformat(),
            "url": "https://arunx.xyz",
            "is_up": True,
            "status_code": 200,
            "response_time_ms": 112,
            "tls_days_remaining": 64,
            "idempotency_key": f"wc-{uuid.uuid4().hex}",
        },
    )
    assert r.status_code == 200 and r.json()["accepted"] == 1

    chks = ext_client.get(f"/api/v1/infra/websites/{site_id}/checks?hours=24")
    assert chks.status_code == 200 and chks.json()["total"] == 1
    assert chks.json()["items"][0]["response_time_ms"] == 112

    tl = ext_client.get("/api/v1/infra/timeline?data_mode=live")
    assert tl.status_code == 200 and tl.json()["total"] >= 1
    assert any(i["kind"] == "website_check" for i in tl.json()["items"])


def test_linux_auth_events_parser():
    collector_dir = Path(__file__).resolve().parents[3] / "collector"
    sys.path.insert(0, str(collector_dir))
    try:
        import linux_auth_events as lae

        ev1 = lae.parse_auth_line("vm-1", "Dec 19 sshd[12]: Failed password for invalid user bob from 203.0.113.5 port 22")
        assert ev1 and ev1["event_type"] == "ssh_auth_failure" and ev1["source_ip"] == "203.0.113.5"
        ev2 = lae.parse_auth_line("vm-1", "Dec 19 kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.8 DST=10.0.0.1")
        assert ev2 and ev2["event_type"] == "ufw_block" and ev2["source_ip"] == "198.51.100.8"
        ev3 = lae.parse_auth_line("vm-1", "Dec 19 sudo:   arun : TTY=pts/0 ; PWD=/home/arun")
        assert ev3 and ev3["event_type"] == "sudo_command" and ev3["username"] == "arun"
    finally:
        sys.path.remove(str(collector_dir))


def test_ssh_bruteforce_detection_and_incident_resolve(ext_client: TestClient):
    headers = _admin_headers(ext_client)
    vm_id = ext_client.post(
        "/api/v1/infra/assets",
        headers=headers,
        json={"name": "ubuntu-vm", "asset_type": "vm", "target": "10.0.0.10"},
    ).json()["id"]
    token = ext_client.post(
        "/api/v1/infra/collectors",
        headers=headers,
        json={"name": "ubuntu-col", "collector_type": "vm", "asset_id": vm_id},
    ).json()["token"]

    now = datetime.now(timezone.utc)
    events = [
        {
            "event_type": "ssh_auth_failure",
            "severity": "medium",
            "summary": f"Failed SSH #{i}",
            "source_ip": "203.0.113.77",
            "username": "root",
            "recorded_at": (now - timedelta(seconds=i * 5)).isoformat(),
            "idempotency_key": f"bf-{i}-{uuid.uuid4().hex}",
        }
        for i in range(5)
    ]
    r = ext_client.post(
        "/api/v1/infra/ingest/endpoint-events",
        headers={"X-Collector-Token": token},
        json={"asset_id": vm_id, "events": events},
    )
    assert r.status_code == 200 and r.json()["accepted"] == 5

    incs = ext_client.get("/api/v1/infra/incidents?status=open").json()["items"]
    bf = [i for i in incs if i["incident_type"] == "ssh_bruteforce_203.0.113.77"]
    assert len(bf) == 1 and bf[0]["severity"] == "high"

    # Resolve incident
    res = ext_client.post(f"/api/v1/infra/incidents/{bf[0]['id']}/resolve", headers=headers)
    assert res.status_code == 200 and res.json()["status"] == "resolved"
    assert len(ext_client.get("/api/v1/infra/incidents?status=open").json()["items"]) == 0

    # Check stale collector endpoint works cleanly
    st = ext_client.post("/api/v1/infra/collectors/check-stale", headers=headers)
    assert st.status_code == 200 and "stale_flagged" in st.json()
