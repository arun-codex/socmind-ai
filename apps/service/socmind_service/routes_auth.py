"""Complete Authentication, Session Management, MFA (TOTP), and Admin User Management API.

Backward compatibility:
- Preserves /api/v1/session/* endpoints untouched for existing clients.
- All state-changing endpoints enforce same-origin + CSRF token verification.
- Never exposes passwords, session token digests, verification tokens, reset tokens, or TOTP secrets after enrollment.
"""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.email_service import (
    send_password_reset_email,
    send_security_notification,
    send_verification_email,
    smtp_is_configured,
    smtp_status,
)
from socmind_service.mfa import (
    build_otpauth_uri,
    digest_recovery_code,
    generate_recovery_codes,
    generate_totp_secret,
    protect_totp_secret,
    reveal_totp_secret,
    verify_totp_code,
)
from socmind_service.models import (
    AuditLog,
    EmailVerificationToken,
    MfaRecoveryCode,
    PasswordResetToken,
    SessionRecord,
    User,
)
from socmind_service.schemas import LoginIn, RoleType, SessionOut, UserOut
from socmind_service.security import (
    AuthContext,
    api_error,
    check_same_origin,
    clear_session_cookie,
    create_user_session,
    derive_csrf_token,
    digest_token,
    get_request_id,
    hash_password,
    rate_limiter,
    require_admin,
    require_csrf,
    require_staff,
    set_session_cookie,
    validate_password_strength,
    verify_password,
)

router_auth = APIRouter(prefix="/api/v1")

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "127.0.0.1"


def _user_agent(request: Request) -> str:
    return (request.headers.get("user-agent") or "")[:300]


def to_user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        handle=user.handle,
        full_name=user.full_name,
        email=user.email,
        role=user.role,  # type: ignore[arg-type]
        active=user.active,
        pending_approval=bool(user.pending_approval),
        email_verified_at=user.email_verified_at,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
        mfa_enabled=user.totp_enabled_at is not None,
    )


def _find_user_by_identifier(db: Session, identifier: str) -> User | None:
    clean = identifier.strip()
    if "@" in clean:
        return db.scalar(select(User).where(func.lower(User.email) == clean.lower()))
    return db.scalar(select(User).where(User.handle == clean))


def _audit_auth(
    db: Session,
    *,
    actor_id: uuid.UUID | None,
    action: str,
    target_id: str,
    request: Request,
    outcome: str,
    summary: dict[str, Any] | None = None,
) -> None:
    meta = dict(summary or {})
    meta.setdefault("ip_address", _client_ip(request))
    ua = _user_agent(request)
    if ua:
        meta.setdefault("user_agent", ua[:160])
    record_audit(
        db,
        actor_id=actor_id,
        action=action,
        target_type="user",
        target_id=target_id,
        request_id=get_request_id(request),
        outcome=outcome,
        change_summary=meta,
    )


def _consume_recovery_code(db: Session, user_id: uuid.UUID, code: str) -> bool:
    digest = digest_recovery_code(code)
    rec = db.scalar(
        select(MfaRecoveryCode).where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.code_hash == digest,
            MfaRecoveryCode.used_at.is_(None),
        )
    )
    if rec is None:
        return False
    rec.used_at = _utcnow()
    db.add(rec)
    return True


def _verify_user_mfa(db: Session, user: User, code: str | None) -> bool:
    if not user.totp_enabled_at or not user.totp_secret_enc:
        return True
    if not code or not code.strip():
        return False
    try:
        secret = reveal_totp_secret(user.totp_secret_enc)
    except ValueError:
        return False
    if verify_totp_code(secret, code):
        return True
    return _consume_recovery_code(db, user.id, code)


# ---------------------------------------------------------------------------
# Strict Request Schemas
# ---------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterIn(_Strict):
    full_name: str = Field(min_length=2, max_length=120)
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)
    accepted_terms: bool = True


class VerifyEmailIn(_Strict):
    token: str = Field(min_length=16, max_length=256)


class EmailIn(_Strict):
    email: str = Field(min_length=5, max_length=254)


class ResetPasswordIn(_Strict):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)


class ChangePasswordIn(_Strict):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)


class ProfileUpdateIn(_Strict):
    full_name: str = Field(min_length=2, max_length=120)


class MfaPasswordIn(_Strict):
    password: str = Field(min_length=1, max_length=256)


class MfaConfirmIn(_Strict):
    code: str = Field(min_length=6, max_length=16)


class MfaDisableIn(_Strict):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=16)


class AdminCreateUserIn(_Strict):
    full_name: str = Field(min_length=2, max_length=120)
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    role: RoleType = "viewer"
    active: bool = True
    email_verified: bool = False


class AdminApproveUserIn(_Strict):
    role: RoleType = "viewer"


# ---------------------------------------------------------------------------
# Public Auth Config
# ---------------------------------------------------------------------------


@router_auth.get("/auth/config", tags=["auth"])
def auth_config() -> dict[str, Any]:
    s = get_settings()
    return {
        "registration_enabled": bool(s.registration_enabled),
        "require_email_verification": bool(s.require_email_verification),
        "require_admin_approval": bool(s.require_admin_approval),
        "remember_me_ttl_days": s.remember_me_ttl_days,
        "session_ttl_hours": s.session_ttl_hours,
        "mfa_available": True,
        "smtp": smtp_status(),
    }


# ---------------------------------------------------------------------------
# Registration & Email Verification
# ---------------------------------------------------------------------------


@router_auth.post("/auth/register", status_code=201, tags=["auth"])
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    check_same_origin(request)
    s = get_settings()
    if not s.registration_enabled:
        raise api_error(403, "REGISTRATION_DISABLED", "Public registration is currently disabled.", request)

    ip = _client_ip(request)
    if not rate_limiter.check(f"register:{ip}", s.auth_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Too many registration attempts. Please try again shortly.", request)

    if not body.accepted_terms:
        raise api_error(400, "TERMS_REQUIRED", "You must accept the terms and privacy notice.", request)

    username = body.username.strip().lower()
    email = body.email.strip().lower()
    if not _USERNAME_RE.match(username):
        raise api_error(400, "INVALID_USERNAME", "Username must be 3-64 characters using letters, numbers, '.', '_' or '-'.", request)
    if not _EMAIL_RE.match(email):
        raise api_error(400, "INVALID_EMAIL", "Please provide a valid email address.", request)
    if body.password != body.confirm_password:
        raise api_error(400, "PASSWORD_MISMATCH", "Passwords do not match.", request)

    pw_errors = validate_password_strength(body.password)
    if pw_errors:
        raise api_error(400, "WEAK_PASSWORD", pw_errors[0], request)

    if db.scalar(select(User).where(User.handle == username)) is not None:
        raise api_error(409, "USERNAME_EXISTS", "That username is already registered.", request)
    if db.scalar(select(User).where(func.lower(User.email) == email)) is not None:
        raise api_error(409, "EMAIL_EXISTS", "That email address is already registered.", request)

    now = _utcnow()
    # Lowest privilege role ONLY — never allow selecting admin/analyst during registration
    user = User(
        id=uuid.uuid4(),
        handle=username,
        full_name=body.full_name.strip(),
        email=email,
        password_hash=hash_password(body.password),
        role="viewer",
        active=not s.require_admin_approval,
        pending_approval=bool(s.require_admin_approval),
        email_verified_at=None,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    db.flush()

    email_sent = False
    if smtp_is_configured():
        raw_token = secrets.token_urlsafe(32)
        db.add(
            EmailVerificationToken(
                id=uuid.uuid4(),
                user_id=user.id,
                token_hash=digest_token(raw_token),
                created_at=now,
                expires_at=now + timedelta(hours=s.email_verification_ttl_hours),
            )
        )
        verify_url = f"{s.allowed_origin.rstrip('/')}/verify-email?token={raw_token}"
        try:
            send_verification_email(to_email=email, full_name=user.full_name, verify_url=verify_url)
            email_sent = True
        except Exception:  # noqa: BLE001
            email_sent = False

    _audit_auth(
        db,
        actor_id=user.id,
        action="auth.register",
        target_id=str(user.id),
        request=request,
        outcome="success",
        summary={"role": "viewer", "pending_approval": user.pending_approval, "email_sent": email_sent},
    )
    db.commit()

    return {
        "user": to_user_out(user).model_dump(mode="json"),
        "pending_approval": bool(user.pending_approval),
        "email_verification_required": bool(s.require_email_verification),
        "email_sent": email_sent,
        "message": (
            "Account created and pending administrator approval."
            if user.pending_approval
            else (
                "Account created. Please verify your email address before signing in."
                if s.require_email_verification and email_sent
                else "Account created."
            )
        ),
    }


@router_auth.post("/auth/verify-email", tags=["auth"])
def verify_email(body: VerifyEmailIn, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    check_same_origin(request)
    token_hash = digest_token(body.token.strip())
    rec = db.scalar(select(EmailVerificationToken).where(EmailVerificationToken.token_hash == token_hash))
    now = _utcnow()
    if rec is None or rec.used_at is not None or rec.expires_at <= now:
        raise api_error(400, "INVALID_TOKEN", "Verification link is invalid or expired.", request)

    user = db.get(User, rec.user_id)
    if user is None:
        raise api_error(400, "INVALID_TOKEN", "Verification link is invalid or expired.", request)

    rec.used_at = now
    user.email_verified_at = now
    user.updated_at = now
    db.add(rec)
    db.add(user)
    _audit_auth(db, actor_id=user.id, action="auth.email_verified", target_id=str(user.id), request=request, outcome="success")
    db.commit()
    return {"verified": True, "message": "Email address verified successfully."}


@router_auth.post("/auth/resend-verification", tags=["auth"])
def resend_verification(body: EmailIn, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    check_same_origin(request)
    s = get_settings()
    if not smtp_is_configured():
        raise api_error(
            503,
            "EMAIL_UNAVAILABLE",
            "Email delivery is not configured on this server. Contact an administrator.",
            request,
        )
    ip = _client_ip(request)
    if not rate_limiter.check(f"resend:{ip}", s.auth_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Too many requests. Please wait before trying again.", request)

    email = body.email.strip().lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email))
    if user is not None and user.email_verified_at is None:
        now = _utcnow()
        raw_token = secrets.token_urlsafe(32)
        db.add(
            EmailVerificationToken(
                id=uuid.uuid4(),
                user_id=user.id,
                token_hash=digest_token(raw_token),
                created_at=now,
                expires_at=now + timedelta(hours=s.email_verification_ttl_hours),
            )
        )
        verify_url = f"{s.allowed_origin.rstrip('/')}/verify-email?token={raw_token}"
        try:
            send_verification_email(to_email=email, full_name=user.full_name, verify_url=verify_url)
        except Exception:  # noqa: BLE001
            pass
        db.commit()

    # Generic response to prevent email enumeration
    return {"message": "If an unverified account matches that email, a verification link has been sent."}


# ---------------------------------------------------------------------------
# Login, Logout, Me, Profile
# ---------------------------------------------------------------------------


@router_auth.post("/auth/login", response_model=SessionOut, tags=["auth"])
def auth_login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> SessionOut:
    check_same_origin(request)
    s = get_settings()
    ip = _client_ip(request)
    ident = body.handle.strip()

    # Dual sliding-window rate limits (per account+IP and per IP)
    if not rate_limiter.check(f"login:{ident.lower()}:{ip}", s.login_rate_limit_per_min, 60) or not rate_limiter.check(
        f"login_ip:{ip}", s.login_ip_rate_limit_per_min, 60
    ):
        retry_sec = max(
            rate_limiter.retry_after(f"login:{ident.lower()}:{ip}", 60),
            rate_limiter.retry_after(f"login_ip:{ip}", 60),
        ) or 60
        raise HTTPException(
            status_code=429,
            detail={
                "code": "RATE_LIMITED",
                "message": f"Too many sign-in attempts. Wait {retry_sec} seconds and try again.",
                "request_id": str(get_request_id(request)),
                "retry_after_seconds": retry_sec,
            },
            headers={"Retry-After": str(retry_sec)},
        )

    now = _utcnow()
    user = _find_user_by_identifier(db, ident)

    if user is not None and user.locked_until is not None and user.locked_until > now:
        _audit_auth(
            db,
            actor_id=user.id,
            action="auth.login_locked",
            target_id=str(user.id),
            request=request,
            outcome="failure",
            summary={"reason": "account_locked"},
        )
        db.commit()
        raise api_error(401, "INVALID_CREDENTIALS", "Invalid credentials or account temporarily locked.", request)

    if user is None or not verify_password(user.password_hash, body.password):
        if user is not None:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= s.login_max_failed_attempts:
                user.locked_until = now + timedelta(minutes=s.login_lockout_minutes)
            user.updated_at = now
            db.add(user)
        _audit_auth(
            db,
            actor_id=user.id if user else None,
            action="auth.login",
            target_id=ident[:64],
            request=request,
            outcome="failure",
            summary={"reason": "invalid_credentials"},
        )
        db.commit()
        raise api_error(401, "INVALID_CREDENTIALS", "Invalid email/username or password.", request)

    if user.pending_approval:
        _audit_auth(
            db,
            actor_id=user.id,
            action="auth.login",
            target_id=str(user.id),
            request=request,
            outcome="failure",
            summary={"reason": "pending_approval"},
        )
        db.commit()
        raise api_error(403, "PENDING_APPROVAL", "Your account is awaiting administrator approval.", request)

    if not user.active:
        _audit_auth(
            db,
            actor_id=user.id,
            action="auth.login",
            target_id=str(user.id),
            request=request,
            outcome="failure",
            summary={"reason": "account_suspended"},
        )
        db.commit()
        raise api_error(403, "ACCOUNT_DISABLED", "This account has been suspended. Contact an administrator.", request)

    if s.require_email_verification and user.email is not None and user.email_verified_at is None and user.role == "viewer":
        raise api_error(403, "EMAIL_NOT_VERIFIED", "Please verify your email address before signing in.", request)

    # Optional TOTP 2FA verification
    if user.totp_enabled_at is not None and user.totp_secret_enc:
        if not body.totp_code:
            raise api_error(401, "MFA_REQUIRED", "Enter your 6-digit authenticator code or recovery code.", request)
        if not _verify_user_mfa(db, user, body.totp_code):
            _audit_auth(
                db,
                actor_id=user.id,
                action="auth.mfa_failed",
                target_id=str(user.id),
                request=request,
                outcome="failure",
            )
            db.commit()
            raise api_error(401, "INVALID_MFA_CODE", "Invalid authenticator or recovery code.", request)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    user.updated_at = now
    db.add(user)

    raw_sid, raw_csrf, expires_at = create_user_session(db, user, request=request, remember_me=body.remember_me)
    _audit_auth(
        db,
        actor_id=user.id,
        action="auth.login",
        target_id=str(user.id),
        request=request,
        outcome="success",
        summary={"role": user.role, "remember_me": body.remember_me, "mfa_used": user.totp_enabled_at is not None},
    )
    db.commit()
    set_session_cookie(response, raw_sid, expires_at)
    return SessionOut(user=to_user_out(user), csrf_token=raw_csrf, expires_at=expires_at)


@router_auth.post("/auth/logout", status_code=204, tags=["auth"])
def auth_logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    db.delete(ctx.session)
    _audit_auth(db, actor_id=ctx.user.id, action="auth.logout", target_id=str(ctx.user.id), request=request, outcome="success")
    db.commit()
    clear_session_cookie(response)
    response.status_code = 204
    return response


@router_auth.get("/auth/me", response_model=UserOut, tags=["auth"])
def auth_me(ctx: AuthContext = Depends(require_staff)) -> UserOut:
    return to_user_out(ctx.user)


@router_auth.patch("/auth/profile", response_model=UserOut, tags=["auth"])
def update_profile(
    body: ProfileUpdateIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> UserOut:
    user = ctx.user
    user.full_name = body.full_name.strip()
    user.updated_at = _utcnow()
    db.add(user)
    _audit_auth(db, actor_id=user.id, action="auth.profile_updated", target_id=str(user.id), request=request, outcome="success")
    db.commit()
    db.refresh(user)
    return to_user_out(user)


# ---------------------------------------------------------------------------
# Forgot / Reset / Change Password
# ---------------------------------------------------------------------------


@router_auth.post("/auth/forgot-password", tags=["auth"])
def forgot_password(body: EmailIn, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    check_same_origin(request)
    s = get_settings()
    if not smtp_is_configured():
        if s.environment == "development" and s.local_dev_reset_preview:
            ip = _client_ip(request)
            if not rate_limiter.check(f"forgot:{ip}", s.auth_rate_limit_per_min, 60):
                raise api_error(429, "RATE_LIMITED", "Too many password reset requests. Please try again shortly.", request)
            email = body.email.strip().lower()
            user = db.scalar(select(User).where(func.lower(User.email) == email))
            dev_reset_url: str | None = None
            if user is not None and user.active:
                now = _utcnow()
                raw_token = secrets.token_urlsafe(32)
                db.add(
                    PasswordResetToken(
                        id=uuid.uuid4(),
                        user_id=user.id,
                        token_hash=digest_token(raw_token),
                        created_at=now,
                        expires_at=now + timedelta(minutes=s.password_reset_ttl_minutes),
                    )
                )
                dev_reset_url = f"{s.allowed_origin.rstrip('/')}/reset-password?token={raw_token}"
                _audit_auth(
                    db,
                    actor_id=user.id,
                    action="auth.password_reset_requested",
                    target_id=str(user.id),
                    request=request,
                    outcome="success",
                    summary={"mode": "local_dev_preview"},
                )
                db.commit()
            return {
                "message": "Local development mode (SMTP disabled): if an active account matches, use the generated reset link.",
                "local_dev_mode": True,
                "local_dev_reset_url": dev_reset_url,
            }
        raise api_error(
            503,
            "EMAIL_UNAVAILABLE",
            "Email delivery is not configured on this server. Administrators must use the local recovery CLI.",
            request,
        )
    ip = _client_ip(request)
    if not rate_limiter.check(f"forgot:{ip}", s.auth_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Too many password reset requests. Please try again shortly.", request)

    email = body.email.strip().lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email))
    if user is not None and user.active:
        now = _utcnow()
        raw_token = secrets.token_urlsafe(32)
        db.add(
            PasswordResetToken(
                id=uuid.uuid4(),
                user_id=user.id,
                token_hash=digest_token(raw_token),
                created_at=now,
                expires_at=now + timedelta(minutes=s.password_reset_ttl_minutes),
            )
        )
        reset_url = f"{s.allowed_origin.rstrip('/')}/reset-password?token={raw_token}"
        try:
            send_password_reset_email(to_email=email, full_name=user.full_name, reset_url=reset_url)
        except Exception:  # noqa: BLE001
            pass
        _audit_auth(db, actor_id=user.id, action="auth.password_reset_requested", target_id=str(user.id), request=request, outcome="success")
        db.commit()

    return {"message": "If an active account matches that email, a password reset link has been sent."}


@router_auth.post("/auth/reset-password", tags=["auth"])
def reset_password(body: ResetPasswordIn, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    check_same_origin(request)
    if body.new_password != body.confirm_password:
        raise api_error(400, "PASSWORD_MISMATCH", "Passwords do not match.", request)
    pw_errors = validate_password_strength(body.new_password)
    if pw_errors:
        raise api_error(400, "WEAK_PASSWORD", pw_errors[0], request)

    now = _utcnow()
    rec = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == digest_token(body.token.strip())))
    if rec is None or rec.used_at is not None or rec.expires_at <= now:
        raise api_error(400, "INVALID_TOKEN", "Password reset link is invalid or expired.", request)

    user = db.get(User, rec.user_id)
    if user is None:
        raise api_error(400, "INVALID_TOKEN", "Password reset link is invalid or expired.", request)

    rec.used_at = now
    user.password_hash = hash_password(body.new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    user.updated_at = now
    db.add(rec)
    db.add(user)
    # Invalidate ALL active sessions after password reset
    revoked = db.execute(delete(SessionRecord).where(SessionRecord.user_id == user.id)).rowcount or 0
    _audit_auth(
        db,
        actor_id=user.id,
        action="auth.password_reset_completed",
        target_id=str(user.id),
        request=request,
        outcome="success",
        summary={"sessions_revoked": int(revoked)},
    )
    db.commit()
    if user.email and smtp_is_configured():
        try:
            send_security_notification(
                to_email=user.email,
                full_name=user.full_name,
                subject="Password reset completed",
                message="Your SOCMind AI password was reset and all previous sessions were signed out.",
            )
        except Exception:  # noqa: BLE001
            pass
    return {"reset": True, "message": "Password updated. You can now sign in with your new password."}


@router_auth.post("/auth/change-password", tags=["auth"])
def change_password(
    body: ChangePasswordIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not verify_password(ctx.user.password_hash, body.current_password):
        _audit_auth(db, actor_id=ctx.user.id, action="auth.password_change", target_id=str(ctx.user.id), request=request, outcome="failure")
        db.commit()
        raise api_error(401, "INVALID_PASSWORD", "Current password is incorrect.", request)
    if body.new_password != body.confirm_password:
        raise api_error(400, "PASSWORD_MISMATCH", "New passwords do not match.", request)
    pw_errors = validate_password_strength(body.new_password)
    if pw_errors:
        raise api_error(400, "WEAK_PASSWORD", pw_errors[0], request)
    if verify_password(ctx.user.password_hash, body.new_password):
        raise api_error(400, "SAME_PASSWORD", "New password must be different from your current password.", request)

    ctx.user.password_hash = hash_password(body.new_password)
    ctx.user.updated_at = _utcnow()
    db.add(ctx.user)
    # Revoke all OTHER sessions for this user
    revoked = (
        db.execute(
            delete(SessionRecord).where(
                SessionRecord.user_id == ctx.user.id,
                SessionRecord.token_digest != ctx.session.token_digest,
            )
        ).rowcount
        or 0
    )
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="auth.password_change",
        target_id=str(ctx.user.id),
        request=request,
        outcome="success",
        summary={"other_sessions_revoked": int(revoked)},
    )
    db.commit()
    return {"changed": True, "other_sessions_revoked": int(revoked)}


# ---------------------------------------------------------------------------
# Active Session Management
# ---------------------------------------------------------------------------


@router_auth.get("/auth/sessions", tags=["auth"])
def list_my_sessions(ctx: AuthContext = Depends(require_staff), db: Session = Depends(get_db)) -> dict[str, Any]:
    now = _utcnow()
    rows = db.scalars(
        select(SessionRecord)
        .where(
            SessionRecord.user_id == ctx.user.id,
            SessionRecord.expires_at > now,
            SessionRecord.revoked_at.is_(None),
        )
        .order_by(SessionRecord.seen_at.desc())
    ).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "ip_address": r.ip_address,
                "user_agent": r.user_agent,
                "remember_me": bool(r.remember_me),
                "created_at": r.created_at.isoformat(),
                "last_activity_at": r.seen_at.isoformat(),
                "expires_at": r.expires_at.isoformat(),
                "is_current": r.id == ctx.session.id,
            }
            for r in rows
        ]
    }


@router_auth.delete("/auth/sessions/{session_id}", status_code=204, tags=["auth"])
def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    rec = db.scalar(select(SessionRecord).where(SessionRecord.id == session_id))
    if rec is None:
        raise api_error(404, "NOT_FOUND", "Session not found.", request)
    if rec.user_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Cannot revoke another user's session.", request)

    is_current = rec.id == ctx.session.id
    db.delete(rec)
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="auth.session_revoked",
        target_id=str(rec.user_id),
        request=request,
        outcome="success",
        summary={"session_id": str(session_id), "is_current": is_current},
    )
    db.commit()
    if is_current:
        clear_session_cookie(response)
    response.status_code = 204
    return response


@router_auth.post("/auth/logout-all", tags=["auth"])
def logout_all_sessions(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    revoked = db.execute(delete(SessionRecord).where(SessionRecord.user_id == ctx.user.id)).rowcount or 0
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="auth.logout_all",
        target_id=str(ctx.user.id),
        request=request,
        outcome="success",
        summary={"sessions_revoked": int(revoked)},
    )
    db.commit()
    clear_session_cookie(response)
    return {"sessions_revoked": int(revoked)}


# ---------------------------------------------------------------------------
# Optional Two-Factor Authentication (TOTP)
# ---------------------------------------------------------------------------


@router_auth.post("/auth/mfa/setup", tags=["auth"])
def mfa_setup(
    body: MfaPasswordIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not verify_password(ctx.user.password_hash, body.password):
        raise api_error(401, "INVALID_PASSWORD", "Password verification failed.", request)
    if ctx.user.totp_enabled_at is not None:
        raise api_error(409, "MFA_ALREADY_ENABLED", "Two-factor authentication is already enabled.", request)

    secret = generate_totp_secret()
    ctx.user.totp_secret_enc = protect_totp_secret(secret)
    ctx.user.updated_at = _utcnow()
    db.add(ctx.user)
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret=secret, account_label=ctx.user.email or ctx.user.handle),
        "issuer": "SOCMind AI",
        "digits": 6,
        "period_seconds": 30,
    }


@router_auth.post("/auth/mfa/confirm", tags=["auth"])
def mfa_confirm(
    body: MfaConfirmIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not ctx.user.totp_secret_enc:
        raise api_error(400, "MFA_NOT_INITIALIZED", "Start two-factor setup before confirming.", request)
    if ctx.user.totp_enabled_at is not None:
        raise api_error(409, "MFA_ALREADY_ENABLED", "Two-factor authentication is already enabled.", request)

    secret = reveal_totp_secret(ctx.user.totp_secret_enc)
    if not verify_totp_code(secret, body.code):
        raise api_error(400, "INVALID_MFA_CODE", "Invalid 6-digit authenticator code.", request)

    now = _utcnow()
    ctx.user.totp_enabled_at = now
    ctx.user.updated_at = now
    db.add(ctx.user)
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == ctx.user.id))
    recovery_codes = generate_recovery_codes(8)
    for rc in recovery_codes:
        db.add(
            MfaRecoveryCode(
                id=uuid.uuid4(),
                user_id=ctx.user.id,
                code_hash=digest_recovery_code(rc),
                created_at=now,
            )
        )
    _audit_auth(db, actor_id=ctx.user.id, action="auth.mfa_enabled", target_id=str(ctx.user.id), request=request, outcome="success")
    db.commit()
    return {"mfa_enabled": True, "recovery_codes": recovery_codes}


@router_auth.post("/auth/mfa/disable", tags=["auth"])
def mfa_disable(
    body: MfaDisableIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not verify_password(ctx.user.password_hash, body.password):
        raise api_error(401, "INVALID_PASSWORD", "Password verification failed.", request)
    if ctx.user.totp_enabled_at is None:
        raise api_error(400, "MFA_NOT_ENABLED", "Two-factor authentication is not enabled.", request)
    if not _verify_user_mfa(db, ctx.user, body.code):
        raise api_error(400, "INVALID_MFA_CODE", "Invalid authenticator or recovery code.", request)

    ctx.user.totp_enabled_at = None
    ctx.user.totp_secret_enc = None
    ctx.user.updated_at = _utcnow()
    db.add(ctx.user)
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == ctx.user.id))
    _audit_auth(db, actor_id=ctx.user.id, action="auth.mfa_disabled", target_id=str(ctx.user.id), request=request, outcome="success")
    db.commit()
    return {"mfa_enabled": False}


@router_auth.post("/auth/mfa/recovery-codes", tags=["auth"])
def regenerate_mfa_codes(
    body: MfaPasswordIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not verify_password(ctx.user.password_hash, body.password):
        raise api_error(401, "INVALID_PASSWORD", "Password verification failed.", request)
    if ctx.user.totp_enabled_at is None:
        raise api_error(400, "MFA_NOT_ENABLED", "Enable two-factor authentication first.", request)

    now = _utcnow()
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == ctx.user.id))
    codes = generate_recovery_codes(8)
    for rc in codes:
        db.add(
            MfaRecoveryCode(
                id=uuid.uuid4(),
                user_id=ctx.user.id,
                code_hash=digest_recovery_code(rc),
                created_at=now,
            )
        )
    _audit_auth(db, actor_id=ctx.user.id, action="auth.mfa_recovery_regenerated", target_id=str(ctx.user.id), request=request, outcome="success")
    db.commit()
    return {"recovery_codes": codes}


# ---------------------------------------------------------------------------
# Admin User Management & Auth Audit Logs
# ---------------------------------------------------------------------------


@router_auth.get("/admin/users/summary", tags=["admin"])
def admin_users_summary(
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = _utcnow()
    since_24h = now - timedelta(hours=24)
    total = db.scalar(select(func.count()).select_from(User)) or 0
    active = db.scalar(select(func.count()).select_from(User).where(User.active.is_(True), User.pending_approval.is_(False))) or 0
    suspended = db.scalar(select(func.count()).select_from(User).where(User.active.is_(False), User.pending_approval.is_(False))) or 0
    pending = db.scalar(select(func.count()).select_from(User).where(User.pending_approval.is_(True))) or 0
    verified = db.scalar(select(func.count()).select_from(User).where(User.email_verified_at.is_not(None))) or 0
    active_sessions = (
        db.scalar(
            select(func.count()).select_from(SessionRecord).where(
                SessionRecord.expires_at > now,
                SessionRecord.revoked_at.is_(None),
            )
        )
        or 0
    )
    recent_logins = (
        db.scalar(
            select(func.count()).select_from(AuditLog).where(
                AuditLog.action.in_(["auth.login", "session.login"]),
                AuditLog.outcome == "success",
                AuditLog.occurred_at >= since_24h,
            )
        )
        or 0
    )
    failed_logins = (
        db.scalar(
            select(func.count()).select_from(AuditLog).where(
                AuditLog.action.in_(["auth.login", "session.login", "auth.login_locked", "auth.mfa_failed"]),
                AuditLog.outcome == "failure",
                AuditLog.occurred_at >= since_24h,
            )
        )
        or 0
    )
    return {
        "total_users": int(total),
        "active_users": int(active),
        "suspended_users": int(suspended),
        "pending_registrations": int(pending),
        "verified_users": int(verified),
        "active_sessions": int(active_sessions),
        "recent_logins_24h": int(recent_logins),
        "failed_logins_24h": int(failed_logins),
    }


@router_auth.get("/admin/users", tags=["admin"])
def admin_list_users(
    search: str | None = Query(default=None, max_length=120),
    role: RoleType | None = None,
    status: str | None = Query(default=None, pattern="^(active|suspended|pending)$"),
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(User)
    if search and search.strip():
        like = f"%{search.strip().lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(User.handle).like(like),
                func.lower(func.coalesce(User.full_name, "")).like(like),
                func.lower(func.coalesce(User.email, "")).like(like),
            )
        )
    if role:
        stmt = stmt.where(User.role == role)
    if status == "active":
        stmt = stmt.where(User.active.is_(True), User.pending_approval.is_(False))
    elif status == "suspended":
        stmt = stmt.where(User.active.is_(False), User.pending_approval.is_(False))
    elif status == "pending":
        stmt = stmt.where(User.pending_approval.is_(True))

    rows = db.scalars(stmt.order_by(User.created_at.desc(), User.handle.asc()).limit(200)).all()
    return {"items": [to_user_out(u).model_dump(mode="json") for u in rows]}


@router_auth.post("/admin/users", status_code=201, response_model=UserOut, tags=["admin"])
def admin_create_user(
    body: AdminCreateUserIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> UserOut:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Administrator privileges required.", request)
    username = body.username.strip().lower()
    email = body.email.strip().lower()
    if not _USERNAME_RE.match(username):
        raise api_error(400, "INVALID_USERNAME", "Invalid username format.", request)
    if not _EMAIL_RE.match(email):
        raise api_error(400, "INVALID_EMAIL", "Invalid email format.", request)
    pw_errors = validate_password_strength(body.password)
    if pw_errors:
        raise api_error(400, "WEAK_PASSWORD", pw_errors[0], request)
    if db.scalar(select(User).where(User.handle == username)) is not None:
        raise api_error(409, "USERNAME_EXISTS", "Username already exists.", request)
    if db.scalar(select(User).where(func.lower(User.email) == email)) is not None:
        raise api_error(409, "EMAIL_EXISTS", "Email already exists.", request)

    now = _utcnow()
    user = User(
        id=uuid.uuid4(),
        handle=username,
        full_name=body.full_name.strip(),
        email=email,
        password_hash=hash_password(body.password),
        role=body.role,
        active=body.active,
        pending_approval=False,
        email_verified_at=now if body.email_verified else None,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    db.flush()
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="admin.user_created",
        target_id=str(user.id),
        request=request,
        outcome="success",
        summary={"role": user.role, "active": user.active},
    )
    db.commit()
    db.refresh(user)
    return to_user_out(user)


@router_auth.post("/admin/users/{user_id}/approve", response_model=UserOut, tags=["admin"])
def admin_approve_user(
    user_id: uuid.UUID,
    body: AdminApproveUserIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> UserOut:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Administrator privileges required.", request)
    user = db.get(User, user_id)
    if user is None:
        raise api_error(404, "NOT_FOUND", "User not found.", request)

    user.pending_approval = False
    user.active = True
    user.role = body.role
    user.updated_at = _utcnow()
    db.add(user)
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="admin.user_approved",
        target_id=str(user.id),
        request=request,
        outcome="success",
        summary={"role": user.role},
    )
    db.commit()
    db.refresh(user)
    return to_user_out(user)


@router_auth.delete("/admin/users/{user_id}/sessions", tags=["admin"])
def admin_revoke_user_sessions(
    user_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Administrator privileges required.", request)
    user = db.get(User, user_id)
    if user is None:
        raise api_error(404, "NOT_FOUND", "User not found.", request)
    revoked = db.execute(delete(SessionRecord).where(SessionRecord.user_id == user.id)).rowcount or 0
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="admin.sessions_revoked",
        target_id=str(user.id),
        request=request,
        outcome="success",
        summary={"sessions_revoked": int(revoked)},
    )
    db.commit()
    return {"sessions_revoked": int(revoked)}


@router_auth.post("/admin/users/{user_id}/reset-password", tags=["admin"])
def admin_initiate_password_reset(
    user_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Administrator privileges required.", request)
    if not smtp_is_configured():
        raise api_error(
            503,
            "EMAIL_UNAVAILABLE",
            "SMTP email delivery is not configured. Use the owner-operated local recovery CLI.",
            request,
        )
    user = db.get(User, user_id)
    if user is None or not user.email:
        raise api_error(404, "EMAIL_MISSING", "User not found or has no email address configured.", request)
    s = get_settings()
    now = _utcnow()
    raw_token = secrets.token_urlsafe(32)
    db.add(
        PasswordResetToken(
            id=uuid.uuid4(),
            user_id=user.id,
            token_hash=digest_token(raw_token),
            created_at=now,
            expires_at=now + timedelta(minutes=s.password_reset_ttl_minutes),
        )
    )
    reset_url = f"{s.allowed_origin.rstrip('/')}/reset-password?token={raw_token}"
    send_password_reset_email(to_email=user.email, full_name=user.full_name, reset_url=reset_url)
    _audit_auth(
        db,
        actor_id=ctx.user.id,
        action="admin.password_reset_sent",
        target_id=str(user.id),
        request=request,
        outcome="success",
    )
    db.commit()
    return {"sent": True}


@router_auth.get("/admin/audit-logs", tags=["admin"])
def admin_audit_logs(
    action_prefix: str | None = Query(default=None, max_length=40),
    outcome: str | None = Query(default=None, pattern="^(success|failure)$"),
    limit: int = Query(default=50, ge=1, le=200),
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(AuditLog)
    if action_prefix and action_prefix.strip():
        stmt = stmt.where(AuditLog.action.startswith(action_prefix.strip()))
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    rows = db.scalars(stmt.order_by(AuditLog.occurred_at.desc(), AuditLog.id.asc()).limit(limit)).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "actor_id": str(r.actor_id) if r.actor_id else None,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "occurred_at": r.occurred_at.isoformat(),
                "outcome": r.outcome,
                "request_id": str(r.request_id),
                "change_summary": dict(r.change_summary or {}),
            }
            for r in rows
        ]
    }
