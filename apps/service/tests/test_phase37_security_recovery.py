"""Phase 3.7 focused security, session isolation, Retry-After throttling, and local recovery tests."""

from __future__ import annotations

import secrets
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from socmind_service.account_recovery import recover_account_password
from socmind_service.config import get_settings
from socmind_service.db import Base, configure_database, get_engine, session_scope
from socmind_service.main import app
from socmind_service.models import AuditLog, SessionRecord, User
from socmind_service.security import hash_password, rate_limiter, verify_password


@pytest.fixture()
def p37_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p37.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("COOKIE_NAME", "__Host-socmind-p37")
    monkeypatch.setenv("ALLOWED_ORIGIN", "https://localhost:8445")
    monkeypatch.setenv("API_INSTANCE_ID", "p37-test")
    monkeypatch.setenv("LOGIN_RATE_LIMIT_PER_MIN", "5")
    monkeypatch.setenv("AI_ENABLED", "false")
    get_settings.cache_clear()
    rate_limiter.reset()
    configure_database(f"sqlite:///{db_file}")
    Base.metadata.create_all(get_engine())

    pw_analyst = "Ana!" + secrets.token_hex(8)
    pw_admin = "Adm!" + secrets.token_hex(8)
    with session_scope() as db:
        db.add(
            User(
                id=uuid.uuid4(),
                handle="disp_analyst",
                password_hash=hash_password(pw_analyst),
                role="analyst",
                active=True,
            )
        )
        db.add(
            User(
                id=uuid.uuid4(),
                handle="disp_admin",
                password_hash=hash_password(pw_admin),
                role="admin",
                active=True,
            )
        )
        db.add(
            User(
                id=uuid.uuid4(),
                handle="disp_inactive",
                password_hash=hash_password("Inact!" + secrets.token_hex(8)),
                role="analyst",
                active=False,
            )
        )
    yield {"pw_analyst": pw_analyst, "pw_admin": pw_admin}
    get_engine().dispose()
    get_settings.cache_clear()
    rate_limiter.reset()


def test_custom_cookie_name_blocks_legacy_cookie_bleed(p37_env):
    with TestClient(app, base_url="https://localhost:8445") as c_login:
        r = c_login.post(
            "/api/v1/session/login",
            json={"handle": "disp_admin", "password": p37_env["pw_admin"]},
            headers={"Origin": "https://localhost:8445"},
        )
        assert r.status_code == 200
        sid = r.cookies.get("__Host-socmind-p37")
        assert sid

    # Sending the valid token under a legacy cookie name MUST be rejected on BOTH status and protected API
    with TestClient(app, base_url="https://localhost:8445") as c_legacy:
        c_legacy.cookies.set("__Host-sid", sid)
        st = c_legacy.get("/api/v1/session/status")
        assert st.status_code == 200 and st.json()["authenticated"] is False
        al = c_legacy.get("/api/v1/alerts")
        assert al.status_code == 401

    with TestClient(app, base_url="https://localhost:8445") as c_legacy2:
        c_legacy2.cookies.set("socmind_sid", sid)
        assert c_legacy2.get("/api/v1/alerts").status_code == 401


def test_login_generic_errors_and_retry_after_header(p37_env):
    with TestClient(app, base_url="https://localhost:8445") as c:
        headers = {"Origin": "https://localhost:8445"}
        r_wrong = c.post("/api/v1/session/login", json={"handle": "disp_analyst", "password": "wrong-password-123"}, headers=headers)
        r_unknown = c.post("/api/v1/session/login", json={"handle": "ghost_user_xyz", "password": "wrong-password-123"}, headers=headers)
        r_inactive = c.post("/api/v1/session/login", json={"handle": "disp_inactive", "password": "wrong-password-123"}, headers=headers)
        assert r_wrong.status_code == r_unknown.status_code == r_inactive.status_code == 401
        assert r_wrong.json()["message"] == r_unknown.json()["message"] == r_inactive.json()["message"]

        # Exhaust rate limit (5/min) for disp_analyst and verify 6th yields 429 + Retry-After header
        for _ in range(4):
            c.post("/api/v1/session/login", json={"handle": "disp_analyst", "password": "wrong-password-123"}, headers=headers)
        r_429 = c.post("/api/v1/session/login", json={"handle": "disp_analyst", "password": "wrong-password-123"}, headers=headers)
        assert r_429.status_code == 429
        retry_hdr = r_429.headers.get("retry-after")
        assert retry_hdr is not None and int(retry_hdr) >= 1
        assert r_429.json().get("retry_after_seconds") == int(retry_hdr)


def test_local_account_recovery_revokes_only_target_and_audits(p37_env):
    headers = {"Origin": "https://localhost:8445"}
    with TestClient(app, base_url="https://localhost:8445") as c_ana, TestClient(app, base_url="https://localhost:8445") as c_adm:
        assert c_ana.post("/api/v1/session/login", json={"handle": "disp_analyst", "password": p37_env["pw_analyst"]}, headers=headers).status_code == 200
        assert c_adm.post("/api/v1/session/login", json={"handle": "disp_admin", "password": p37_env["pw_admin"]}, headers=headers).status_code == 200

        # Refuse mismatched workspace confirmation & short password
        with session_scope() as db:
            with pytest.raises(ValueError, match="Target mismatch"):
                recover_account_password(
                    db,
                    handle="disp_analyst",
                    new_password="NewValidPass!" + secrets.token_hex(6),
                    confirm_label="wrong-project",
                    expected_label="p37-test",
                )
            with pytest.raises(ValueError, match="at least 12"):
                recover_account_password(
                    db,
                    handle="disp_analyst",
                    new_password="short",
                    confirm_label="p37-test",
                    expected_label="p37-test",
                )

        # Perform valid owner-operated recovery on disposable analyst
        new_pw = "Rec!" + secrets.token_hex(8)
        with session_scope() as db:
            summary = recover_account_password(
                db,
                handle="disp_analyst",
                new_password=new_pw,
                confirm_label="p37-test",
                expected_label="p37-test",
                reason="disposable_p37_test",
            )
            assert summary["role_preserved"] == "analyst"
            assert summary["active_preserved"] is True
            assert summary["sessions_revoked"] == 1

            # Verify audit entry omits raw secret completely
            aud = db.scalar(select(AuditLog).where(AuditLog.action == "account.password_recovered"))
            assert aud is not None
            assert new_pw not in str(aud.change_summary)
            assert p37_env["pw_analyst"] not in str(aud.change_summary)

            u_ana = db.scalar(select(User).where(User.handle == "disp_analyst"))
            assert u_ana is not None and verify_password(u_ana.password_hash, new_pw)
            assert db.query(SessionRecord).filter_by(user_id=u_ana.id).count() == 0

        # Old analyst session rejected; admin session untouched
        assert c_ana.get("/api/v1/alerts").status_code == 401
        assert c_adm.get("/api/v1/alerts").status_code == 200

        # Analyst old password fails; new password succeeds with analyst role preserved (admin route denied)
        assert c_ana.post("/api/v1/session/login", json={"handle": "disp_analyst", "password": p37_env["pw_analyst"]}, headers=headers).status_code == 401
        r_new = c_ana.post("/api/v1/session/login", json={"handle": "disp_analyst", "password": new_pw}, headers=headers)
        assert r_new.status_code == 200
        assert r_new.json()["user"]["role"] == "analyst"
        assert c_ana.get("/api/v1/audit").status_code == 403
