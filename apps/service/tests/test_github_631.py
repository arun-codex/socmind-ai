"""SOCMind AI 6.3.1 — Server-side approval, collaborator guard, and write engine tests."""
from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import GitHubRepoControl, InfraAsset
from socmind_service.security import rate_limiter
from socmind_service.seed import ensure_seed_data

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from github_write_engine import GitHubWriteEngine


@pytest.fixture
def lab631(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'gh631.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SEED_ADMIN_HANDLE", "admin")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "Local631!pass")
    monkeypatch.setenv("GITHUB_OWNER_ACCOUNT", "arun-codex")
    monkeypatch.delenv("GITHUB_MGMT_TOKEN", raising=False)
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(url)
    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
        collab = InfraAsset(name="collab", asset_type="github_repo", target="nitinbharwad84-ops/csc-guardrail", data_mode="live", enabled=True)
        db.add(collab)
        db.flush()
        db.add(GitHubRepoControl(asset_id=collab.id, repo_full_name=collab.target, capabilities_json={}))
    with TestClient(app) as client:
        r = client.post("/api/v1/session/login", json={"handle": "admin", "password": "Local631!pass"})
        assert r.status_code == 200
        yield client, {"X-CSRF-Token": r.json()["csrf_token"]}
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path / 'unused.db'}")


def test_cannot_bypass_approval_or_write_collaborator_repo(lab631):
    c, csrf = lab631
    # Collaborator repo write refused even though public
    col_r = c.post(
        "/api/v1/github/mgmt/operations/plan",
        headers=csrf,
        json={"repo_full_name": "nitinbharwad84-ops/csc-guardrail", "action": "file_write"},
    )
    assert col_r.status_code == 403 and col_r.json()["code"] == "COLLABORATOR_WRITE_NOT_AUTHORIZED"

    # Sensitive action planned on owned repo
    p = c.post(
        "/api/v1/github/mgmt/operations/plan",
        headers=csrf,
        json={"repo_full_name": "arun-codex/socmind-test", "action": "merge_main"},
    )
    assert p.status_code == 201
    op = p.json()
    assert op["status"] == "awaiting_approval"

    # Sending owner_approved=true from client WITHOUT server-side /approve MUST fail 403
    bypass = c.post(
        f"/api/v1/github/mgmt/operations/{op['id']}/execute",
        headers=csrf,
        json={"confirm": True, "owner_approved": True, "nonce": op["nonce"]},
    )
    assert bypass.status_code == 403 and bypass.json()["code"] == "OWNER_APPROVAL_REQUIRED"

    # Server-side /approve records approval properly
    ap = c.post(
        f"/api/v1/github/mgmt/operations/{op['id']}/approve",
        headers=csrf,
        json={"confirm": True, "approval_note": "Approved for disposable test"},
    )
    assert ap.status_code == 200 and ap.json()["owner_approved"] is True and ap.json()["status"] == "planned"

    # Now /execute passes the approval gate and stops honestly at missing GITHUB_MGMT_TOKEN
    ex = c.post(
        f"/api/v1/github/mgmt/operations/{op['id']}/execute",
        headers=csrf,
        json={"confirm": True, "nonce": op["nonce"]},
    )
    assert ex.status_code == 409 and ex.json()["code"] == "MGMT_CREDENTIAL_NOT_CONFIGURED"


def test_write_engine_all_verified_operations():
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        m = req.method
        if "/git/ref/heads/" in path and m == "GET":
            return httpx.Response(200, json={"object": {"sha": "abc123def456"}})
        if path.endswith("/git/refs") and m == "POST":
            return httpx.Response(201, json={"ref": "refs/heads/review/test"})
        if "/contents/" in path:
            if m == "GET":
                return httpx.Response(200, json={"sha": "file_sha_1"})
            if m == "PUT":
                return httpx.Response(200, json={"content": {"sha": "file_sha_2"}})
        if path.endswith("/pulls") and m == "POST":
            return httpx.Response(201, json={"number": 42})
        if path.endswith("/pulls/42") and m == "GET":
            return httpx.Response(200, json={"number": 42, "html_url": "https://github.com/t/r/pull/42"})
        if path.endswith("/issues") and m == "POST":
            return httpx.Response(201, json={"number": 9})
        if path.endswith("/issues/9"):
            return httpx.Response(200, json={"number": 9, "state": "closed" if m == "GET" else "open", "html_url": "https://github.com/t/r/issues/9"})
        if path.endswith("/dispatches") and m == "POST":
            return httpx.Response(204)
        if path.endswith("/cancel") and m == "POST":
            return httpx.Response(202)
        if path.endswith("/actions/runs/77") and m == "GET":
            return httpx.Response(200, json={"id": 77, "status": "completed"})
        if path.endswith("/releases") and m == "POST":
            return httpx.Response(201, json={"id": 55})
        if path.endswith("/releases/55") and m == "GET":
            return httpx.Response(200, json={"id": 55, "tag_name": "v0.1-test"})
        return httpx.Response(404)

    eng = GitHubWriteEngine(token="ghs_mock")
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        assert eng.execute_and_verify(action="branch_create", repo_full_name="t/r", target_ref="review/test", payload={"from_branch": "main"}, client=c).ok
        assert eng.execute_and_verify(action="file_write", repo_full_name="t/r", target_ref="review/test", payload={"path": "README.md", "content": "hi"}, client=c).ok
        assert eng.execute_and_verify(action="pr_create", repo_full_name="t/r", target_ref="review/test", payload={"title": "Test PR"}, client=c).ok
        assert eng.execute_and_verify(action="issue_manage", repo_full_name="t/r", target_ref=None, payload={"title": "Test"}, client=c).ok
        assert eng.execute_and_verify(action="issue_manage", repo_full_name="t/r", target_ref=None, payload={"issue_number": 9, "state": "closed"}, client=c).ok
        assert eng.execute_and_verify(action="workflow_dispatch", repo_full_name="t/r", target_ref="review/test", payload={"workflow_id": "ci.yml"}, client=c).ok
        assert eng.execute_and_verify(action="workflow_cancel", repo_full_name="t/r", target_ref=None, payload={"run_id": 77}, client=c).ok
        assert eng.execute_and_verify(action="release_create", repo_full_name="t/r", target_ref="v0.1-test", payload={"tag_name": "v0.1-test"}, client=c).ok


def test_renewable_github_app_jwt_and_env_resolution(tmp_path, monkeypatch):
    import os
    import subprocess
    from datetime import datetime, timedelta, timezone
    from github_app_auth import resolve_token_from_env, sign_app_jwt_openssl

    key_file = tmp_path / "test_app.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key_file), "2048"], check=True, capture_output=True)
    os.chmod(key_file, 0o600)

    jwt_tok = sign_app_jwt_openssl("12345", key_file)
    assert len(jwt_tok.split(".")) == 3

    # Loose permissions must be rejected
    os.chmod(key_file, 0o644)
    with pytest.raises(ValueError):
        sign_app_jwt_openssl("12345", key_file)
    os.chmod(key_file, 0o600)

    monkeypatch.setenv("GITHUB_MGMT_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_MGMT_INSTALLATION_ID", "67890")
    monkeypatch.setenv("GITHUB_MGMT_APP_PRIVATE_KEY_PATH", str(key_file))
    monkeypatch.setenv("GITHUB_MGMT_TOKEN", "ghp_fallback_pat")

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["Authorization"].startswith("Bearer ")
        exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        return httpx.Response(201, json={"token": "ghs_renewable_app_token", "expires_at": exp})

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        tok, mode = resolve_token_from_env(
            app_id_var="GITHUB_MGMT_APP_ID",
            install_id_var="GITHUB_MGMT_INSTALLATION_ID",
            key_path_var="GITHUB_MGMT_APP_PRIVATE_KEY_PATH",
            pat_var="GITHUB_MGMT_TOKEN",
            client=c,
        )
    assert mode == "github_app" and tok == "ghs_renewable_app_token"
