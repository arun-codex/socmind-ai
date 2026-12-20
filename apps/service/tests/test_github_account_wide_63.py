"""SOCMind AI 6.3 — Account-wide GitHub discovery, controls & bulk operation tests."""
from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.routes_github_account import fetch_all_account_repos
from socmind_service.security import rate_limiter
from socmind_service.seed import ensure_seed_data

SECRET = "test-acct-webhook-secret"


@pytest.fixture
def acct_lab(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'gh_acct.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SEED_ADMIN_HANDLE", "admin")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "LocalAcct!63pass")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(url)
    Base.metadata.create_all(get_engine())
    with session_scope() as db:
        ensure_seed_data(db)
    with TestClient(app) as client:
        r = client.post("/api/v1/session/login", json={"handle": "admin", "password": "LocalAcct!63pass"})
        assert r.status_code == 200
        yield client, {"X-CSRF-Token": r.json()["csrf_token"]}
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path / 'unused.db'}")


def test_paginated_discovery_helper():
    def handler(req: httpx.Request):
        if "page=2" in str(req.url):
            return httpx.Response(200, json=[{"full_name": "acct/repo-2", "private": True, "archived": True}])
        return httpx.Response(
            200,
            headers={"Link": '<https://api.github.com/user/repos?page=2>; rel="next"'},
            json=[{"full_name": "acct/repo-1", "private": False, "fork": True}],
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        repos = fetch_all_account_repos(c, "acct", "User", token="ghp_test")
    assert [r["full_name"] for r in repos] == ["acct/repo-1", "acct/repo-2"]


def test_installation_auto_discovery_controls_and_bulk(acct_lab):
    c, csrf = acct_lab
    assert c.post(
        "/api/v1/github/account/installations",
        headers=csrf,
        json={"account_login": "example-user", "account_type": "User", "access_scope": "all"},
    ).status_code == 201
    assert c.post(
        "/api/v1/github/account/installations",
        headers=csrf,
        json={"account_login": "example-org", "account_type": "Organization", "access_scope": "all"},
    ).status_code == 201

    # Simulate installation_repositories webhook auto-discovering 3 repos (active, archived, template)
    payload = {
        "action": "added",
        "installation": {"account": {"login": "example-user"}},
        "repositories_added": [
            {"full_name": "example-user/active-app", "private": False, "archived": False, "fork": False, "is_template": False},
            {"full_name": "example-user/old-archive", "private": True, "archived": True, "fork": False, "is_template": False},
            {"full_name": "example-user/starter-tpl", "private": False, "archived": False, "fork": False, "is_template": True},
        ],
    }
    raw = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    w = c.post(
        "/api/v1/github/intel/webhook",
        content=raw,
        headers={"X-GitHub-Event": "installation_repositories", "X-GitHub-Delivery": "d-inst-1", "X-Hub-Signature-256": sig},
    )
    assert w.status_code == 200 and w.json()["auto_discovered"]["created"] == 3

    ov = c.get("/api/v1/github/account/overview?data_mode=live").json()
    assert ov["totals"]["total"] == 3
    assert ov["totals"]["archived"] == 1
    assert ov["totals"]["read_only"] == 1
    assert ov["totals"]["templates"] == 1

    by_name = {r["repo_full_name"]: r for r in ov["repositories"]}
    arch_id = by_name["example-user/old-archive"]["asset_id"]
    active_id = by_name["example-user/active-app"]["asset_id"]
    tpl_id = by_name["example-user/starter-tpl"]["asset_id"]

    # Archived repo refuses write plan & refuses removing read_only lock
    assert c.patch(f"/api/v1/github/account/repos/{arch_id}/control", headers=csrf, json={"read_only": False}).status_code == 409
    assert c.post("/api/v1/github/mgmt/operations/plan", headers=csrf, json={"repo_full_name": "example-user/old-archive", "action": "file_write"}).status_code == 403

    # Exclude starter template
    assert c.patch(f"/api/v1/github/account/repos/{tpl_id}/control", headers=csrf, json={"excluded": True}).status_code == 200

    # Bulk dry-run plans only active-app and skips archived + excluded cleanly
    bulk = c.post(
        "/api/v1/github/account/bulk/plan",
        headers=csrf,
        json={"asset_ids": [active_id, arch_id, tpl_id], "action": "file_write", "dry_run": True},
    )
    assert bulk.status_code == 201
    bd = bulk.json()
    assert bd["dry_run"] is True and bd["planned_count"] == 1 and bd["skipped_count"] == 2
    assert bd["planned"][0]["repo"] == "example-user/active-app"
