"""SOCMind AI 6.3 — GitHub Read/Write Management & Token Renewal tests."""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import User
from socmind_service.security import hash_password, rate_limiter
from socmind_service.seed import ensure_seed_data

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from github_app_auth import GitHubAppTokenManager, jwt_preview_unsigned


@pytest.fixture
def mgmt_lab(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'gh63.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SEED_ADMIN_HANDLE", "admin")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "LocalMgmt!63pass")
    monkeypatch.delenv("GITHUB_MGMT_TOKEN", raising=False)
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(url)
    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
        db.add(User(handle="viewer63", password_hash=hash_password("Viewer!63pass"), role="viewer", active=True))
    with TestClient(app) as client:
        r = client.post("/api/v1/session/login", json={"handle": "admin", "password": "LocalMgmt!63pass"})
        assert r.status_code == 200
        csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
        yield client, csrf
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path / 'unused.db'}")


def test_github_mgmt_policies_replay_and_honest_refusal(mgmt_lab):
    c, csrf = mgmt_lab
    st = c.get("/api/v1/github/mgmt/status").json()
    assert st["mgmt_token_configured"] is False
    assert st["branch_protection_bypass_allowed"] is False
    assert st["default_write_branch_policy"] == "review/*"

    # Secret value in metadata forbidden
    bad = c.post(
        "/api/v1/github/mgmt/operations/plan",
        headers=csrf,
        json={"repo_full_name": "arun-codex/test-repo", "action": "secret_update", "metadata": {"secret_value": "nope"}},
    )
    assert bad.status_code == 422

    # Ordinary file_write defaults to review/* branch
    p = c.post(
        "/api/v1/github/mgmt/operations/plan",
        headers=csrf,
        json={"repo_full_name": "arun-codex/test-repo", "action": "file_write", "diff_preview": "+hello"},
    )
    assert p.status_code == 201
    op = p.json()
    assert op["target_ref"].startswith("review/")
    assert op["sensitive"] is False and op["reversible"] is True

    # Missing confirm rejected
    assert c.post(f"/api/v1/github/mgmt/operations/{op['id']}/execute", headers=csrf, json={"confirm": False, "nonce": op["nonce"]}).status_code == 422
    # Bad replay nonce rejected
    assert c.post(f"/api/v1/github/mgmt/operations/{op['id']}/execute", headers=csrf, json={"confirm": True, "nonce": "0" * 48}).status_code == 403
    # Honest refusal when GITHUB_MGMT_TOKEN is absent
    ex = c.post(f"/api/v1/github/mgmt/operations/{op['id']}/execute", headers=csrf, json={"confirm": True, "nonce": op["nonce"]})
    assert ex.status_code == 409 and ex.json()["code"] == "MGMT_CREDENTIAL_NOT_CONFIGURED"

    # Sensitive & irreversible repo_delete requires explicit owner approval
    d = c.post(
        "/api/v1/github/mgmt/operations/plan",
        headers=csrf,
        json={"repo_full_name": "arun-codex/test-repo", "action": "repo_delete"},
    ).json()
    assert d["sensitive"] is True and d["requires_owner_approval"] is True and d["reversible"] is False
    assert c.post(f"/api/v1/github/mgmt/operations/{d['id']}/execute", headers=csrf, json={"confirm": True, "owner_approved": False, "nonce": d["nonce"]}).status_code == 403
    assert c.post(f"/api/v1/github/mgmt/operations/{d['id']}/rollback", headers=csrf).status_code == 409
    assert c.post(f"/api/v1/github/mgmt/operations/{d['id']}/cancel", headers=csrf).status_code == 200

    # Viewer blocked
    c.cookies.clear()
    lv = c.post("/api/v1/session/login", json={"handle": "viewer63", "password": "Viewer!63pass"})
    assert lv.status_code == 200
    assert c.get("/api/v1/github/mgmt/operations").status_code == 403
    assert c.post("/api/v1/github/mgmt/operations/plan", headers={"X-CSRF-Token": lv.json()["csrf_token"]}, json={"repo_full_name": "arun-codex/test-repo", "action": "file_write"}).status_code == 403


def test_github_app_token_manager_caches_and_renews():
    calls = {"n": 0}

    def handler(_req):
        calls["n"] += 1
        exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        return httpx.Response(201, json={"token": f"ghs_tok_{calls['n']}", "expires_at": exp})

    mgr = GitHubAppTokenManager(app_id="12345", installation_id="67890")
    assert "." in jwt_preview_unsigned("12345")
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        t1 = mgr.get_token("signed.jwt.1", client=c)
        t2 = mgr.get_token("signed.jwt.1", client=c)
        assert t1 == t2 == "ghs_tok_1" and calls["n"] == 1
        mgr._cached.expires_at = 0  # simulate expiry
        t3 = mgr.get_token("signed.jwt.2", client=c)
        assert t3 == "ghs_tok_2" and calls["n"] == 2
