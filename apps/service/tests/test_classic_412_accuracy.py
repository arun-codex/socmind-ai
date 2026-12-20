"""SOCMind AI 4.12 — Authoritative overview aggregates, multi-value filters, and top-open-alert tests."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import Alert, Asset, Incident, LogSource, User
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data


@pytest.fixture()
def lab_client(tmp_path: Path):
    db_file = tmp_path / "classic_412.db"
    old_env = {k: os.environ.get(k) for k in (
        "DATABASE_URL", "ENVIRONMENT", "COOKIE_SECURE",
        "SEED_ADMIN_HANDLE", "SEED_ADMIN_PASSWORD",
    )}
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["ENVIRONMENT"] = "development"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["SEED_ADMIN_HANDLE"] = "admin"
    os.environ["SEED_ADMIN_PASSWORD"] = "AdminStrong!Pass412"
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")

    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
        if db.query(User).filter_by(handle="viewer412").first() is None:
            db.add(
                User(
                    handle="viewer412",
                    password_hash=hash_password("ViewerStrong!Pass412"),
                    role="viewer",
                    active=True,
                )
            )
        admin_user = db.query(User).filter_by(handle="admin").first()
        src = LogSource(
            name="src-412",
            source_type="synthetic",
            data_mode="demo",
            enabled=True,
            created_by=admin_user.id,
        )
        db.add(src)
        db.flush()
        for asset_ref, crit in (("payroll", True), ("portal", False)):
            if db.get(Asset, asset_ref) is None:
                db.add(Asset(asset_ref=asset_ref, critical=crit))
        now = datetime.now(timezone.utc)
        inc_open = Incident(title="Open inc", owner_id=admin_user.id, state="open")
        inc_closed = Incident(
            title="Closed inc",
            owner_id=admin_user.id,
            state="closed",
            resolution="Resolved in test fixture",
            closed_at=now,
        )
        db.add_all([inc_open, inc_closed])
        db.flush()
        # 100-point RESOLVED alert (must NOT win top_open_alert!)
        db.add(Alert(
            source_id=src.id, data_mode="demo", window_start=now - timedelta(hours=1),
            source_ip="192.0.2.40", asset_ref="payroll", rule_ids=["R1", "R2", "R3"],
            rule_version="v1", rule_points=100, risk=100, critical_snapshot=True,
            facts={}, state="resolved", owner_id=admin_user.id, disposition="Resolved", incident_id=inc_closed.id,
        ))
        # 90-point NEW alert (MUST win top_open_alert!)
        db.add(Alert(
            source_id=src.id, data_mode="demo", window_start=now - timedelta(minutes=20),
            source_ip="192.0.2.10", asset_ref="payroll", rule_ids=["R1", "R3"],
            rule_version="v1", rule_points=90, risk=90, critical_snapshot=True,
            facts={}, state="new",
        ))
        # 85-point INVESTIGATING alert (must be included in open & high/critical counts!)
        db.add(Alert(
            source_id=src.id, data_mode="demo", window_start=now - timedelta(minutes=10),
            source_ip="192.0.2.11", asset_ref="payroll", rule_ids=["R1", "R3"],
            rule_version="v1", rule_points=85, risk=85, critical_snapshot=True,
            facts={}, state="investigating", owner_id=admin_user.id, incident_id=inc_open.id,
        ))
        # 45-point ESCALATED medium alert (also linked to inc_open -> incident count must stay 1!)
        db.add(Alert(
            source_id=src.id, data_mode="demo", window_start=now - timedelta(minutes=5),
            source_ip="192.0.2.20", asset_ref="portal", rule_ids=["R1"],
            rule_version="v1", rule_points=45, risk=45, critical_snapshot=False,
            facts={}, state="escalated", owner_id=admin_user.id, incident_id=inc_open.id,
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


def test_overview_100_resolved_vs_90_open_and_multivalue_filters(lab_client: TestClient):
    r = lab_client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass412"})
    assert r.status_code == 200

    ov = lab_client.get("/api/v1/overview?data_mode=demo")
    assert ov.status_code == 200, ov.text
    data = ov.json()
    assert data["total_alerts"] == 4
    assert data["open_alerts"] == 3  # new + investigating + escalated
    assert data["open_high_critical"] == 2  # 90 (critical) + 85 (high)
    assert data["open_critical"] == 1  # only open 90, NOT resolved 100
    assert data["open_incidents"] == 1  # deduped even though 2 alerts link to it!
    assert data["closed_incidents"] == 1
    assert data["top_open_alert"] is not None
    assert data["top_open_alert"]["risk"] == 90
    assert data["top_open_alert"]["state"] == "new"

    # Multi-value state filter
    open_list = lab_client.get("/api/v1/alerts?data_mode=demo&state=new,investigating,escalated").json()["items"]
    assert len(open_list) == 3

    # Multi-value severity + state filter
    hc_open = lab_client.get(
        "/api/v1/alerts?data_mode=demo&severity=high,critical&state=new,investigating,escalated"
    ).json()["items"]
    assert len(hc_open) == 2
    assert {a["risk"] for a in hc_open} == {90, 85}


def test_viewer_blocked_from_live_overview_and_alerts(lab_client: TestClient):
    r = lab_client.post("/api/v1/session/login", json={"handle": "viewer412", "password": "ViewerStrong!Pass412"})
    assert r.status_code == 200
    assert lab_client.get("/api/v1/overview?data_mode=live").status_code == 403
    assert lab_client.get("/api/v1/alerts?data_mode=live").status_code == 403
    assert lab_client.get("/api/v1/overview?data_mode=demo").status_code == 200


def test_website_security_headers_helper():
    import httpx
    from socmind_service.routes_infra import SECURITY_HEADER_NAMES, _inspect_security_headers

    headers = httpx.Headers({
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        # intentionally omit Content-Security-Policy
    })
    parsed = _inspect_security_headers(headers)
    assert tuple(parsed.keys()) == SECURITY_HEADER_NAMES
    assert parsed["strict-transport-security"] == "max-age=31536000; includeSubDomains"
    assert parsed["x-content-type-options"] == "nosniff"
    assert parsed["x-frame-options"] == "DENY"
    assert parsed["referrer-policy"] == "strict-origin-when-cross-origin"
    assert parsed["content-security-policy"] is None


def test_infra_incident_resolve_records_audit(lab_client: TestClient):
    from socmind_service.models import InfraAsset, InfraIncident

    r = lab_client.post("/api/v1/session/login", json={"handle": "admin", "password": "AdminStrong!Pass412"})
    assert r.status_code == 200
    csrf = r.json()["csrf_token"]

    with session_scope() as db:
        asset = InfraAsset(
            name="Test Host 413",
            asset_type="vm",
            target="192.0.2.50",
            data_mode="live",
            status="degraded",
        )
        db.add(asset)
        db.flush()
        inc = InfraIncident(
            asset_id=asset.id,
            incident_type="high_cpu",
            severity="medium",
            title="Sustained CPU",
            summary="CPU above 90%",
            status="open",
        )
        db.add(inc)
        db.commit()
        inc_id = str(inc.id)

    res = lab_client.post(f"/api/v1/infra/incidents/{inc_id}/resolve", headers={"X-CSRF-Token": csrf})
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "resolved"
    assert res.json()["resolved_at"] is not None
