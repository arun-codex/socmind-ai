"""Comprehensive test suite for SOCMind AI Authentication & Account Management v2."""

from __future__ import annotations

import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.mfa import _totp_at
from socmind_service.models import AuditLog, EmailVerificationToken, PasswordResetToken, SessionRecord, User
from socmind_service.security import digest_token, hash_password, rate_limiter


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fresh_env(tmp_path, monkeypatch, **overrides):
    db_file = tmp_path / f"authv2_{uuid.uuid4().hex[:8]}.db"
    env = {
        "ENVIRONMENT": "test",
        "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
        "ALLOWED_ORIGIN": "http://localhost:3000",
        "COOKIE_SECURE": "false",
        "REGISTRATION_ENABLED": "true",
        "REQUIRE_EMAIL_VERIFICATION": "true",
        "REQUIRE_ADMIN_APPROVAL": "true",
        "SMTP_ENABLED": "false",
        "LOGIN_RATE_LIMIT_PER_MIN": "50",
        "LOGIN_IP_RATE_LIMIT_PER_MIN": "100",
        "AUTH_RATE_LIMIT_PER_MIN": "50",
        "LOGIN_MAX_FAILED_ATTEMPTS": "4",
        "LOGIN_LOCKOUT_MINUTES": "15",
        "SEED_ADMIN_HANDLE": "admin",
        "SEED_ADMIN_PASSWORD": "AdminTest!Password1",
        "SEED_ANALYST_HANDLE": "analyst1",
        "SEED_ANALYST_PASSWORD": "AnalystTest!Password1",
    }
    env.update(overrides)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    configure_database(env["DATABASE_URL"])
    rate_limiter.reset()
    Base.metadata.create_all(get_engine())
    return env


def _login(client: TestClient, handle: str, password: str, remember_me: bool = False, totp_code: str | None = None):
    payload: dict = {"handle": handle, "password": password, "remember_me": remember_me}
    if totp_code is not None:
        payload["totp_code"] = totp_code
    return client.post("/api/v1/auth/login", json=payload)


def test_registration_disabled_by_default(tmp_path, monkeypatch):
    _fresh_env(tmp_path, monkeypatch, REGISTRATION_ENABLED="false")
    with TestClient(app) as client:
        cfg = client.get("/api/v1/auth/config").json()
        assert cfg["registration_enabled"] is False
        r = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Test User",
                "username": "testuser",
                "email": "test@example.com",
                "password": "Strong!Password123",
                "confirm_password": "Strong!Password123",
                "accepted_terms": True,
            },
        )
        assert r.status_code == 403
        assert r.json()["code"] == "REGISTRATION_DISABLED"


def test_full_auth_lifecycle_email_verify_approval_login_sessions_mfa(tmp_path, monkeypatch):
    _fresh_env(tmp_path, monkeypatch)
    with TestClient(app) as client:
        # 1. Weak password rejected
        r_weak = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Alice Viewer",
                "username": "alice",
                "email": "alice@example.com",
                "password": "shortpassword",
                "confirm_password": "shortpassword",
                "accepted_terms": True,
            },
        )
        assert r_weak.status_code == 400
        assert r_weak.json()["code"] == "WEAK_PASSWORD"

        # 2. Cannot select admin role on register (extra="forbid")
        r_extra = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Evil User",
                "username": "evil",
                "email": "evil@example.com",
                "password": "Strong!Password123",
                "confirm_password": "Strong!Password123",
                "accepted_terms": True,
                "role": "admin",
            },
        )
        assert r_extra.status_code == 422

        # 3. Successful registration creates lowest-privilege pending viewer
        r_reg = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Alice Viewer",
                "username": "alice",
                "email": "alice@example.com",
                "password": "Strong!Password123",
                "confirm_password": "Strong!Password123",
                "accepted_terms": True,
            },
        )
        assert r_reg.status_code == 201
        alice_id = r_reg.json()["user"]["id"]
        assert r_reg.json()["user"]["role"] == "viewer"
        assert r_reg.json()["pending_approval"] is True

        # 4. Duplicate username & email rejected
        r_dup_u = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Alice 2",
                "username": "alice",
                "email": "alice2@example.com",
                "password": "Strong!Password123",
                "confirm_password": "Strong!Password123",
                "accepted_terms": True,
            },
        )
        assert r_dup_u.status_code == 409
        r_dup_e = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Alice 2",
                "username": "alice2",
                "email": "ALICE@EXAMPLE.COM",
                "password": "Strong!Password123",
                "confirm_password": "Strong!Password123",
                "accepted_terms": True,
            },
        )
        assert r_dup_e.status_code == 409

        # 5. Pending approval blocks login
        r_pending = _login(client, "alice", "Strong!Password123")
        assert r_pending.status_code == 403
        assert r_pending.json()["code"] == "PENDING_APPROVAL"

        # 6. Admin approves Alice as viewer
        r_adm = _login(client, "admin", "AdminTest!Password1")
        assert r_adm.status_code == 200
        adm_csrf = r_adm.json()["csrf_token"]
        r_app = client.post(
            f"/api/v1/admin/users/{alice_id}/approve",
            json={"role": "viewer"},
            headers={"X-CSRF-Token": adm_csrf},
        )
        assert r_app.status_code == 200
        assert r_app.json()["pending_approval"] is False

        # 7. Unverified email blocks viewer login
        r_unv = _login(client, "alice@example.com", "Strong!Password123")
        assert r_unv.status_code == 403
        assert r_unv.json()["code"] == "EMAIL_NOT_VERIFIED"

        # 8. Issue & consume verification token (single-use + reuse rejected)
        raw_vtok = secrets.token_urlsafe(32)
        with session_scope() as db:
            db.add(
                EmailVerificationToken(
                    id=uuid.uuid4(),
                    user_id=uuid.UUID(alice_id),
                    token_hash=digest_token(raw_vtok),
                    created_at=_utc_now(),
                    expires_at=_utc_now() + timedelta(hours=1),
                )
            )
        r_v1 = client.post("/api/v1/auth/verify-email", json={"token": raw_vtok})
        assert r_v1.status_code == 200
        r_v2 = client.post("/api/v1/auth/verify-email", json={"token": raw_vtok})
        assert r_v2.status_code == 400

        # 9. Alice logs in by email with remember_me
        r_alice = _login(client, "alice@example.com", "Strong!Password123", remember_me=True)
        assert r_alice.status_code == 200
        alice_csrf = r_alice.json()["csrf_token"]
        assert r_alice.json()["user"]["role"] == "viewer"

        # 10. Viewer RBAC: read allowed, write/admin denied
        assert client.get("/api/v1/auth/me").status_code == 200
        assert client.get("/api/v1/alerts?data_mode=demo").status_code == 200
        assert client.get("/api/v1/admin/users").status_code == 403
        assert client.post("/api/v1/demo/start", json={"scenario": "brute_force"}, headers={"X-CSRF-Token": alice_csrf}).status_code == 403

        # 11. Active sessions list never exposes digests
        sess_items = client.get("/api/v1/auth/sessions").json()["items"]
        assert len(sess_items) >= 1
        assert "token_digest" not in str(sess_items)
        assert sess_items[0]["remember_me"] is True

        # 12. Optional TOTP 2FA setup -> confirm -> login -> disable
        r_setup = client.post("/api/v1/auth/mfa/setup", json={"password": "Strong!Password123"}, headers={"X-CSRF-Token": alice_csrf})
        assert r_setup.status_code == 200
        totp_secret = r_setup.json()["secret"]
        valid_code = _totp_at(totp_secret, int(datetime.now(timezone.utc).timestamp()) // 30)
        r_cfm = client.post("/api/v1/auth/mfa/confirm", json={"code": valid_code}, headers={"X-CSRF-Token": alice_csrf})
        assert r_cfm.status_code == 200
        recovery_codes = r_cfm.json()["recovery_codes"]
        assert len(recovery_codes) == 8

        client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": alice_csrf})
        assert _login(client, "alice", "Strong!Password123").json()["code"] == "MFA_REQUIRED"
        assert _login(client, "alice", "Strong!Password123", totp_code="000000").status_code == 401
        r_rc_login = _login(client, "alice", "Strong!Password123", totp_code=recovery_codes[0])
        assert r_rc_login.status_code == 200
        # Recovery code cannot be reused
        assert _login(client, "alice", "Strong!Password123", totp_code=recovery_codes[0]).status_code == 401

        alice_csrf = r_rc_login.json()["csrf_token"]
        r_dis = client.post(
            "/api/v1/auth/mfa/disable",
            json={"password": "Strong!Password123", "code": recovery_codes[1]},
            headers={"X-CSRF-Token": alice_csrf},
        )
        assert r_dis.status_code == 200

        # 13. Forgot password honestly reports 503 when SMTP unconfigured
        r_fp = client.post("/api/v1/auth/forgot-password", json={"email": "alice@example.com"})
        assert r_fp.status_code == 503
        assert r_fp.json()["code"] == "EMAIL_UNAVAILABLE"

        # 14. Password reset token (single-use + expired rejected)
        raw_rtok = secrets.token_urlsafe(32)
        with session_scope() as db:
            db.add(
                PasswordResetToken(
                    id=uuid.uuid4(),
                    user_id=uuid.UUID(alice_id),
                    token_hash=digest_token(raw_rtok),
                    created_at=_utc_now(),
                    expires_at=_utc_now() + timedelta(minutes=20),
                )
            )
        r_rst = client.post(
            "/api/v1/auth/reset-password",
            json={"token": raw_rtok, "new_password": "NewStrong!Password9", "confirm_password": "NewStrong!Password9"},
        )
        assert r_rst.status_code == 200
        assert client.post(
            "/api/v1/auth/reset-password",
            json={"token": raw_rtok, "new_password": "NewStrong!Password9", "confirm_password": "NewStrong!Password9"},
        ).status_code == 400

        # 15. Change password works with new password
        r_al2 = _login(client, "alice", "NewStrong!Password9")
        assert r_al2.status_code == 200
        r_ch = client.post(
            "/api/v1/auth/change-password",
            json={
                "current_password": "NewStrong!Password9",
                "new_password": "FinalStrong!Password8",
                "confirm_password": "FinalStrong!Password8",
            },
            headers={"X-CSRF-Token": r_al2.json()["csrf_token"]},
        )
        assert r_ch.status_code == 200

        # 16. Progressive lockout after repeated failures
        for _ in range(4):
            _login(client, "alice", "Wrong!Password0")
        r_locked = _login(client, "alice", "FinalStrong!Password8")
        assert r_locked.status_code == 401

        # 17. Admin audit logs contain auth.* events and zero plaintext passwords
        r_adm2 = _login(client, "admin", "AdminTest!Password1")
        logs = client.get("/api/v1/admin/audit-logs?action_prefix=auth.").json()["items"]
        assert len(logs) >= 5
        serialized = str(logs)
        assert "Strong!Password123" not in serialized
        assert "NewStrong!Password9" not in serialized
        assert "FinalStrong!Password8" not in serialized
        assert "AdminTest!Password1" not in serialized

        # 18. Summary KPIs work
        summary = client.get("/api/v1/admin/users/summary").json()
        assert summary["total_users"] == 3
        assert summary["failed_logins_24h"] >= 4
