"""SOCMind AI 6.2 — GitHub Security Intelligence tests."""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import Alert, User
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from github_intel_poller import probe_repo

SECRET = "test-webhook-secret-62"


def _sign(raw: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()


@pytest.fixture
def gh_lab(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'gh62.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SEED_ADMIN_HANDLE", "admin")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "LocalGh!62pass")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(url)
    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
        db.add(User(handle="viewer62", password_hash=hash_password("Viewer!62pass"), role="viewer", active=True))
    with TestClient(app) as client:
        r = client.post("/api/v1/session/login", json={"handle": "admin", "password": "LocalGh!62pass"})
        assert r.status_code == 200
        csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
        yield client, csrf
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path / 'unused.db'}")


def _post_hook(client: TestClient, event: str, payload: dict, *, delivery: str | None = None, sig: str | None = None):
    raw = json.dumps(payload).encode()
    headers = {"X-GitHub-Event": event, "Content-Type": "application/json"}
    if delivery is not None:
        headers["X-GitHub-Delivery"] = delivery
    headers["X-Hub-Signature-256"] = sig if sig is not None else _sign(raw)
    return client.post("/api/v1/github/intel/webhook", content=raw, headers=headers)


def test_github_enroll_rbac_and_webhook_security(gh_lab):
    c, csrf = gh_lab
    assert c.post("/api/v1/github/intel/repos", headers=csrf, json={"repo_full_name": "invalid"}).status_code == 422
    r = c.post("/api/v1/github/intel/repos", headers=csrf, json={"repo_full_name": "arun-codex/socmind-ai", "data_mode": "live"})
    assert r.status_code == 201
    asset_id = r.json()["asset_id"]
    assert c.post("/api/v1/github/intel/repos", headers=csrf, json={"repo_full_name": "arun-codex/socmind-ai", "data_mode": "live"}).status_code == 409

    # Tampered signature rejected
    assert _post_hook(c, "push", {"repository": {"full_name": "arun-codex/socmind-ai"}}, delivery="d-bad", sig="sha256=deadbeef").status_code == 403
    # Missing delivery ID rejected
    assert _post_hook(c, "push", {"repository": {"full_name": "arun-codex/socmind-ai"}}, delivery=None).status_code == 400

    # Secret scanning metadata -> high security alert, raw secret NEVER stored
    secret_payload = {
        "action": "created",
        "repository": {"full_name": "arun-codex/socmind-ai", "html_url": "https://github.com/arun-codex/socmind-ai"},
        "alert": {"number": 7, "secret_type": "github_pat", "secret": "SHOULD_NEVER_BE_STORED", "html_url": "https://github.com/arun-codex/socmind-ai/security/secret-scanning/7"},
    }
    res1 = _post_hook(c, "secret_scanning_alert", secret_payload, delivery="d-sec-1")
    assert res1.status_code == 200 and res1.json()["alert_emitted"] is True
    # Replay / duplicate delivery ignored
    res_dup = _post_hook(c, "secret_scanning_alert", secret_payload, delivery="d-sec-1")
    assert res_dup.status_code == 200 and res_dup.json()["duplicate"] is True

    events_txt = json.dumps(c.get("/api/v1/github/intel/events?data_mode=live").json())
    alerts_txt = json.dumps(c.get("/api/v1/github/intel/alerts?data_mode=live").json())
    assert "SHOULD_NEVER_BE_STORED" not in events_txt
    assert "SHOULD_NEVER_BE_STORED" not in alerts_txt
    assert c.get("/api/v1/github/intel/alerts?data_mode=demo").json()["items"] == []

    # Sensitive workflow change -> security alert
    wf_change = {
        "ref": "refs/heads/main",
        "repository": {"full_name": "arun-codex/socmind-ai"},
        "commits": [{"modified": [".github/workflows/deploy.yml"]}],
    }
    assert _post_hook(c, "push", wf_change, delivery="d-wf-mod").json()["alert_emitted"] is True

    # Repeated workflow failure -> operational alert (distinct from cyberattack)
    for i in range(3):
        wf_fail = {
            "action": "completed",
            "repository": {"full_name": "arun-codex/socmind-ai"},
            "workflow_run": {"name": "CI", "conclusion": "failure"},
        }
        rf = _post_hook(c, "workflow_run", wf_fail, delivery=f"d-fail-{i}")
        assert rf.status_code == 200
        if i == 2:
            assert rf.json()["alert_emitted"] is True

    # Visibility change -> security alert
    vis = {"action": "publicized", "repository": {"full_name": "arun-codex/socmind-ai"}}
    assert _post_hook(c, "repository", vis, delivery="d-vis-1").json()["alert_emitted"] is True

    with session_scope() as db:
        soc_alerts = db.query(Alert).filter(Alert.data_mode == "live").all()
        op_alert = next(a for a in soc_alerts if "gh_repeated_workflow_failure" in a.rule_ids)
        assert op_alert.facts["kind"] == "operational" and op_alert.facts["mitre_attack"] == []
        sec_alert = next(a for a in soc_alerts if "gh_secret_scanning_high" in a.rule_ids)
        assert sec_alert.facts["kind"] == "security" and sec_alert.facts["mitre_attack"] == []
        assert sec_alert.facts["mitre_reason"]

    # Viewer blocked from live intel and enrollment
    c.cookies.clear()
    lv = c.post("/api/v1/session/login", json={"handle": "viewer62", "password": "Viewer!62pass"})
    assert lv.status_code == 200
    assert c.get("/api/v1/github/intel/overview?data_mode=live").status_code == 403
    assert c.delete(f"/api/v1/github/intel/repos/{asset_id}", headers={"X-CSRF-Token": lv.json()["csrf_token"]}).status_code == 403


def test_poller_handles_auth_expiry_and_rate_limits():
    def mk(status, headers=None, body=None):
        return httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(status, headers=headers or {}, json=body or {})))

    assert probe_repo(mk(200, {"X-RateLimit-Remaining": "4999"}, {"private": False, "default_branch": "main"}), "arun-codex/socmind-ai", token="ghp_x").auth_status == "ok"
    assert probe_repo(mk(401), "arun-codex/socmind-ai", token="expired").auth_status == "expired"
    assert probe_repo(mk(429, {"Retry-After": "0"}), "arun-codex/socmind-ai", max_retries=0).auth_status == "rate_limited"
    assert probe_repo(mk(404), "arun-codex/project-2027").auth_status == "not_found"
