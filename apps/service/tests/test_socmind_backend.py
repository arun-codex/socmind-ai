"""Comprehensive backend verification tests covering T01-T08, auth, RBAC, CSRF, and workflows."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.detection import EventInput, detect_and_score_events
from socmind_service.main import app
from socmind_service.models import Alert, AlertEvent, AuditLog, Event, ImportJob, Incident, ModelRegistry, User
from socmind_service.ml_runtime import FEATURE_VERSION, model_runtime
from socmind_service.security import rate_limiter
from socmind_service.seed import ensure_seed_data
from socmind_service.worker import claim_next_import, process_claimed_job, run_once

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    pg_url = os.environ.get("TEST_DATABASE_URL", "").strip()
    if pg_url:
        db_url = pg_url
    else:
        db_file = tmp_path / "test_socmind.db"
        db_url = f"sqlite:///{db_file}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("MODEL_ARTIFACT_PATH", "")
    monkeypatch.setenv("MODEL_EXPECTED_SHA256", "")
    get_settings.cache_clear()
    rate_limiter.reset()

    configure_database(db_url)
    engine = get_engine()
    if pg_url:
        assert engine.dialect.name == "postgresql", f"Expected postgresql dialect, got {engine.dialect.name}"
        Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with session_scope() as db:
        ensure_seed_data(db, admin_password="AdminLab!2026", analyst_password="AnalystLab!2026")

    with TestClient(app) as c:
        yield c

    engine.dispose()
    get_settings.cache_clear()


def _login(client: TestClient, handle: str, password: str) -> dict:
    resp = client.post("/api/v1/session/login", json={"handle": handle, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_t01_demo_csv_and_json_parity(client: TestClient, tmp_path, monkeypatch):
    sess = _login(client, "arun", "AnalystLab!2026")
    csrf = sess["csrf_token"]

    demo_csv = (FIXTURES / "demo.csv").read_bytes()
    resp = client.post(
        "/api/v1/imports",
        files={"file": ("demo.csv", demo_csv, "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 202, resp.text
    imp = resp.json()
    assert imp["state"] == "queued"
    assert imp["accepted"] == 43

    assert run_once(use_ml=False) is True

    imp_after = client.get(f"/api/v1/imports/{imp['id']}").json()
    assert imp_after["state"] == "complete"

    alerts_resp = client.get(f"/api/v1/alerts?import_id={imp['id']}").json()
    alerts = alerts_resp["items"]
    assert len(alerts) == 4
    assert [a["risk"] for a in alerts] == [100, 85, 55, 45]
    assert [a["severity"] for a in alerts] == ["critical", "high", "medium", "medium"]
    assert [a["source_ip"] for a in alerts] == ["192.0.2.40", "192.0.2.10", "192.0.2.30", "192.0.2.20"]
    assert alerts[0]["rule_ids"] == ["R1", "R2", "R3"]
    assert alerts[1]["rule_ids"] == ["R1", "R3"]
    assert alerts[2]["rule_ids"] == ["R2"]
    assert alerts[3]["rule_ids"] == ["R1"]
    assert alerts[0]["facts"]["batch_group_count"] == 9
    assert alerts[0]["model_version"] is None
    assert alerts[0]["model_score"] is None

    # Verify evidence link counts match expected.json (11, 6, 5, 5)
    expected_counts = [11, 6, 5, 5]
    for alert, exp_count in zip(alerts, expected_counts):
        ev_resp = client.get(f"/api/v1/alerts/{alert['id']}/events").json()
        assert len(ev_resp["items"]) == exp_count

    # Verify overview reconciles with queue
    ov = client.get(f"/api/v1/overview?import_id={imp['id']}").json()
    assert ov["total_alerts"] == 4
    assert ov["open_high_critical"] == 2
    assert ov["open_incidents"] == 0
    assert ov["by_severity"]["critical"] == 1
    assert ov["by_severity"]["high"] == 1
    assert ov["by_severity"]["medium"] == 2

    # Verify JSON parity on demo.json
    demo_json = (FIXTURES / "demo.json").read_bytes()
    resp_json = client.post(
        "/api/v1/imports",
        files={"file": ("demo.json", demo_json, "application/json")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp_json.status_code == 202
    imp_j = resp_json.json()
    assert run_once(use_ml=False) is True
    alerts_j = client.get(f"/api/v1/alerts?import_id={imp_j['id']}").json()["items"]
    assert [a["risk"] for a in alerts_j] == [100, 85, 55, 45]
    assert [a["rule_ids"] for a in alerts_j] == [a["rule_ids"] for a in alerts]


def test_t02_invalid_and_duplicate_files_rejected_atomically(client: TestClient):
    sess = _login(client, "arun", "AnalystLab!2026")
    csrf = sess["csrf_token"]

    for fname, expected_field in [("invalid.csv", "outcome"), ("duplicate-id.csv", "event_ref")]:
        content = (FIXTURES / fname).read_bytes()
        resp = client.post(
            "/api/v1/imports",
            files={"file": (fname, content, "text/csv")},
            headers={"X-CSRF-Token": csrf},
        )
        assert resp.status_code == 422, resp.text
        err = resp.json()
        assert err["code"] == "VALIDATION_ERROR"
        assert err["rows"][0]["row"] == 2
        assert err["rows"][0]["field"] == expected_field

    with session_scope() as db:
        assert db.scalar(select(func.count()).select_from(ImportJob)) == 0
        assert db.scalar(select(func.count()).select_from(Event)) == 0

    # Oversized > 5 MiB -> 413
    oversized = b"event_ref,occurred_at,source_ip,user_ref,asset_ref,outcome\n" + (b"x" * (5 * 1024 * 1024 + 10))
    resp_big = client.post(
        "/api/v1/imports",
        files={"file": ("big.csv", oversized, "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp_big.status_code == 413


def test_t03_idempotent_duplicate_bytes(client: TestClient):
    sess = _login(client, "arun", "AnalystLab!2026")
    csrf = sess["csrf_token"]
    demo_csv = (FIXTURES / "demo.csv").read_bytes()

    r1 = client.post("/api/v1/imports", files={"file": ("demo.csv", demo_csv, "text/csv")}, headers={"X-CSRF-Token": csrf})
    assert r1.status_code == 202
    assert run_once(use_ml=False) is True

    r2 = client.post("/api/v1/imports", files={"file": ("demo_copy.csv", demo_csv, "text/csv")}, headers={"X-CSRF-Token": csrf})
    assert r2.status_code == 200
    assert r2.json()["id"] == r1.json()["id"]

    with session_scope() as db:
        assert db.scalar(select(func.count()).select_from(ImportJob)) == 1
        assert db.scalar(select(func.count()).select_from(Event)) == 43
        assert db.scalar(select(func.count()).select_from(Alert)) == 4


def test_t04_time_boundaries_unit():
    import uuid
    t0 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)

    # Exactly 120s inclusive -> R1 triggers
    evs_120 = [
        EventInput(uuid.uuid4(), f"e{i}", t0 + timedelta(seconds=i * 30), "192.0.2.20", "u20", "portal", "failure")
        for i in range(5)
    ]
    res_120 = detect_and_score_events(evs_120, {"portal": False}, use_ml=False)
    assert len(res_120.alerts) == 1
    assert res_120.alerts[0].rule_ids == ["R1"]

    # 121s span -> does NOT trigger
    evs_121 = evs_120[:-1] + [
        EventInput(uuid.uuid4(), "e4", t0 + timedelta(seconds=121), "192.0.2.20", "u20", "portal", "failure")
    ]
    res_121 = detect_and_score_events(evs_121, {"portal": False}, use_ml=False)
    assert len(res_121.alerts) == 0

    # Split across 09:05:00Z boundary -> 2 groups, 0 alerts
    boundary = datetime(2026, 12, 1, 9, 4, 30, tzinfo=timezone.utc)
    evs_split = [
        EventInput(uuid.uuid4(), f"s{i}", boundary + timedelta(seconds=i * 10), "192.0.2.60", "u60", "portal", "failure")
        for i in range(5)
    ]
    res_split = detect_and_score_events(evs_split, {"portal": False}, use_ml=False)
    assert res_split.group_count == 2
    assert len(res_split.alerts) == 0


def test_t05_worker_lease_recovery_prevents_stale_commit(client: TestClient):
    sess = _login(client, "arun", "AnalystLab!2026")
    demo_csv = (FIXTURES / "demo.csv").read_bytes()
    r = client.post(
        "/api/v1/imports",
        files={"file": ("demo.csv", demo_csv, "text/csv")},
        headers={"X-CSRF-Token": sess["csrf_token"]},
    )
    assert r.status_code == 202
    imp_id = r.json()["id"]

    # Worker 1 claims the job, then stalls/crashes (lease expires)
    with session_scope() as db:
        claimed1 = claim_next_import(db)
        assert claimed1 is not None
        job_uuid, old_token, attempt1 = claimed1
        assert attempt1 == 1
        job = db.get(ImportJob, job_uuid)
        job.lease_until = datetime.now(timezone.utc) - timedelta(seconds=10)

    # Worker 2 reclaims expired lease
    with session_scope() as db:
        claimed2 = claim_next_import(db)
        assert claimed2 is not None
        _, new_token, attempt2 = claimed2
        assert attempt2 == 2
        assert new_token != old_token

    # Old worker wakes up late -> cannot commit
    assert process_claimed_job(job_uuid, old_token, use_ml=False) is False
    # New worker commits cleanly
    assert process_claimed_job(job_uuid, new_token, use_ml=False) is True

    alerts = client.get(f"/api/v1/alerts?import_id={imp_id}").json()["items"]
    assert len(alerts) == 4


def test_t06_auth_rbac_csrf_and_optimistic_locking(client: TestClient):
    # Unauthenticated blocked
    assert client.get("/api/v1/alerts").status_code == 401

    # Analyst cannot read audit or modify users
    analyst = _login(client, "arun", "AnalystLab!2026")
    assert client.get("/api/v1/audit").status_code == 403
    assert client.patch(
        f"/api/v1/users/{analyst['user']['id']}",
        json={"role": "admin", "active": True},
        headers={"X-CSRF-Token": analyst["csrf_token"]},
    ).status_code == 403

    # Missing CSRF blocked on writes
    demo_csv = (FIXTURES / "demo.csv").read_bytes()
    assert client.post("/api/v1/imports", files={"file": ("demo.csv", demo_csv, "text/csv")}).status_code == 403

    # Import & process
    imp = client.post(
        "/api/v1/imports",
        files={"file": ("demo.csv", demo_csv, "text/csv")},
        headers={"X-CSRF-Token": analyst["csrf_token"]},
    ).json()
    run_once(use_ml=False)
    alert = client.get(f"/api/v1/alerts?import_id={imp['id']}").json()["items"][0]

    # Claim alert (version 1 -> 2)
    r_claim = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        json={"version": 1, "state": "investigating"},
        headers={"X-CSRF-Token": analyst["csrf_token"]},
    )
    assert r_claim.status_code == 200
    assert r_claim.json()["version"] == 2

    # Stale edit with version 1 returns 409
    r_stale = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        json={"version": 1, "state": "resolved", "disposition": "stale"},
        headers={"X-CSRF-Token": analyst["csrf_token"]},
    )
    assert r_stale.status_code == 409

    # Logout revokes session
    r_out = client.post("/api/v1/session/logout", headers={"X-CSRF-Token": analyst["csrf_token"]})
    assert r_out.status_code == 204
    assert client.get("/api/v1/session").status_code == 401

    # Admin can inspect audit log and cannot demote last active admin
    admin = _login(client, "admin", "AdminLab!2026")
    audit_resp = client.get("/api/v1/audit")
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()["items"]) >= 3

    demote_self = client.patch(
        f"/api/v1/users/{admin['user']['id']}",
        json={"role": "analyst", "active": True},
        headers={"X-CSRF-Token": admin["csrf_token"]},
    )
    assert demote_self.status_code == 409

    # Rate limit triggers 429 on 6th login attempt in 1 minute
    for _ in range(5):
        client.post("/api/v1/session/login", json={"handle": "nobody", "password": "bad"})
    r_429 = client.post("/api/v1/session/login", json={"handle": "nobody", "password": "bad"})
    assert r_429.status_code == 429


def test_t07_and_t09_incident_lifecycle_and_redacted_report(client: TestClient):
    sess = _login(client, "arun", "AnalystLab!2026")
    csrf = sess["csrf_token"]
    uid = sess["user"]["id"]

    demo_csv = (FIXTURES / "demo.csv").read_bytes()
    imp = client.post(
        "/api/v1/imports",
        files={"file": ("demo.csv", demo_csv, "text/csv")},
        headers={"X-CSRF-Token": csrf},
    ).json()
    run_once(use_ml=False)

    alerts = client.get(f"/api/v1/alerts?import_id={imp['id']}").json()["items"]
    a1, a2 = alerts[0], alerts[1]

    # Claim both alerts
    a1 = client.patch(f"/api/v1/alerts/{a1['id']}", json={"version": 1, "state": "investigating"}, headers={"X-CSRF-Token": csrf}).json()
    a2 = client.patch(f"/api/v1/alerts/{a2['id']}", json={"version": 1, "state": "investigating"}, headers={"X-CSRF-Token": csrf}).json()

    # Add append-only note to a1
    n1 = client.post(f"/api/v1/alerts/{a1['id']}/notes", json={"body": "Verified 10 failures against payroll."}, headers={"X-CSRF-Token": csrf})
    assert n1.status_code == 201

    # Create incident from a1
    inc_resp = client.post(
        "/api/v1/incidents",
        json={"title": "Payroll brute-force activity", "owner_id": uid, "alert_id": a1["id"], "alert_version": a1["version"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert inc_resp.status_code == 201
    inc = inc_resp.json()

    # Link second alert a2
    inc = client.post(
        f"/api/v1/incidents/{inc['id']}/alerts",
        json={"version": inc["version"], "alert_id": a2["id"], "alert_version": a2["version"]},
        headers={"X-CSRF-Token": csrf},
    ).json()

    # Closure must fail while alerts are active
    r_early_close = client.patch(
        f"/api/v1/incidents/{inc['id']}",
        json={"version": inc["version"], "state": "closed", "resolution": "Premature"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_early_close.status_code == 409

    # Resolve both linked alerts
    linked = client.get(f"/api/v1/incidents/{inc['id']}/alerts").json()["items"]
    for la in linked:
        r_res = client.patch(
            f"/api/v1/alerts/{la['id']}",
            json={"version": la["version"], "state": "resolved", "disposition": "Account password rotated and verified."},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_res.status_code == 200

    # Close case with resolution
    r_close = client.patch(
        f"/api/v1/incidents/{inc['id']}",
        json={"version": inc["version"], "state": "closed", "resolution": "Both escalated alerts resolved after password reset."},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_close.status_code == 200
    assert r_close.json()["state"] == "closed"

    # Redacted report omits source IPs, user aliases, and notes
    rep_resp = client.get(f"/api/v1/incidents/{inc['id']}/report")
    assert rep_resp.status_code == 200
    assert rep_resp.headers.get("cache-control") == "no-store"
    rep = rep_resp.json()
    assert rep["alert_count"] == 2
    rep_text = json.dumps(rep)
    assert "192.0.2." not in rep_text
    assert "Verified 10 failures" not in rep_text
    assert "u10" not in rep_text


def test_t08_missing_model_falls_back_cleanly(client: TestClient, monkeypatch):
    model_runtime._reset_cache()
    monkeypatch.setenv("MODEL_ARTIFACT_PATH", "nonexistent_model_file.joblib")
    monkeypatch.setenv("MODEL_EXPECTED_SHA256", "0" * 64)
    get_settings.cache_clear()

    sess = _login(client, "arun", "AnalystLab!2026")
    demo_csv = (FIXTURES / "demo.csv").read_bytes()
    imp = client.post(
        "/api/v1/imports",
        files={"file": ("demo.csv", demo_csv, "text/csv")},
        headers={"X-CSRF-Token": sess["csrf_token"]},
    ).json()
    assert run_once(use_ml=True) is True

    alerts = client.get(f"/api/v1/alerts?import_id={imp['id']}").json()["items"]
    assert [a["risk"] for a in alerts] == [100, 85, 55, 45]
    assert all(a["model_version"] is None and a["model_score"] is None for a in alerts)
    assert alerts[0]["facts"]["ml_status"] == "fallback"


def test_ml_verified_artifact_and_tamper_fallback(client: TestClient, monkeypatch):
    eval_path = FIXTURES.parents[1] / "ml" / "reports" / "evaluation_summary.json"
    summary = json.loads(eval_path.read_text(encoding="utf-8"))
    art = summary["promotion_decision"]["artifact"]
    assert art is not None
    art_path = FIXTURES.parents[1] / art["path"].replace("\\", "/")

    # 1. Tampered SHA-256 must fall back cleanly
    model_runtime._reset_cache()
    monkeypatch.setenv("MODEL_ARTIFACT_PATH", str(art_path))
    monkeypatch.setenv("MODEL_EXPECTED_SHA256", "deadbeef" * 8)
    get_settings.cache_clear()
    assert model_runtime.status()["mode"] == "fallback"

    # 2. Valid SHA-256 + registered model scores cleanly
    model_runtime._reset_cache()
    monkeypatch.setenv("MODEL_EXPECTED_SHA256", art["sha256"])
    get_settings.cache_clear()
    assert model_runtime.status()["mode"] == "hybrid"

    with session_scope() as db:
        db.add(
            ModelRegistry(
                version=art["model_version"],
                artifact_sha256=art["sha256"],
                feature_version=FEATURE_VERSION,
                metrics=summary["validation_comparison"]["random_forest"],
            )
        )

    sess = _login(client, "arun", "AnalystLab!2026")
    demo_csv = (FIXTURES / "demo.csv").read_bytes()
    imp = client.post(
        "/api/v1/imports",
        files={"file": ("demo.csv", demo_csv, "text/csv")},
        headers={"X-CSRF-Token": sess["csrf_token"]},
    ).json()
    assert run_once(use_ml=True) is True

    alerts = client.get(f"/api/v1/alerts?import_id={imp['id']}").json()["items"]
    assert len(alerts) == 4
    assert all(a["model_version"] == art["model_version"] for a in alerts)
    assert all(0.0 <= a["model_score"] <= 1.0 for a in alerts)
    assert all(a["facts"]["ml_status"] == "applied" for a in alerts)
    model_runtime._reset_cache()
