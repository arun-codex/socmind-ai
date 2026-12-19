"""Security helpers: Argon2id passwords, opaque sessions, CSRF, origin checks, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.models import SessionRecord, User

# Tuned Argon2id parameters suitable for 2 vCPU / 3.8 GiB RAM VMs
_ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def validate_password_strength(password: str) -> list[str]:
    """Return a list of password requirement failures (empty list means valid)."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if not any(c.islower() for c in password):
        errors.append("Password must contain at least one lowercase letter.")
    if not any(c.isupper() for c in password):
        errors.append("Password must contain at least one uppercase letter.")
    if not any(c.isdigit() for c in password):
        errors.append("Password must contain at least one digit.")
    if not any(not c.isalnum() for c in password):
        errors.append("Password must contain at least one symbol.")
    return errors


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def digest_token(raw_token: str) -> bytes:
    return hashlib.sha256(raw_token.encode("utf-8")).digest()


def derive_csrf_token(raw_sid: str) -> str:
    return hmac.new(raw_sid.encode("utf-8"), b"socmind-csrf-v1", hashlib.sha256).hexdigest()


def new_session_tokens() -> tuple[str, str]:
    raw_sid = secrets.token_urlsafe(32)
    return raw_sid, derive_csrf_token(raw_sid)


def get_cookie_name() -> str:
    settings = get_settings()
    return settings.cookie_name if settings.cookie_secure else "socmind_sid"


def set_session_cookie(response: Response, raw_sid: str, expires_at: datetime) -> None:
    settings = get_settings()
    max_age = max(1, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
    response.set_cookie(
        key=get_cookie_name(),
        value=raw_sid,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=get_cookie_name(),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


def get_request_id(request: Request) -> uuid.UUID:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, uuid.UUID):
        return rid
    new_rid = uuid.uuid4()
    request.state.request_id = new_rid
    return new_rid


def api_error(status_code: int, code: str, message: str, request: Request | None = None, rows: list | None = None) -> HTTPException:
    rid = str(get_request_id(request)) if request is not None else str(uuid.uuid4())
    detail: dict = {"code": code, "message": message, "request_id": rid}
    if rows is not None:
        detail["rows"] = rows
    return HTTPException(status_code=status_code, detail=detail)


class SlidingWindowLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str, max_requests: int, window_seconds: int = 60) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_requests:
                return False
            q.append(now)
            return True

    def retry_after(self, key: str, window_seconds: int = 60) -> int:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return 0
            while q and q[0] <= cutoff:
                q.popleft()
            if not q:
                return 0
            return max(1, int((q[0] + window_seconds) - now + 0.999))

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowLimiter()


def check_same_origin(request: Request) -> None:
    """Validate Origin (or Referer origin) on state-changing requests including login."""
    settings = get_settings()
    origin = request.headers.get("origin")
    if not origin:
        referer = request.headers.get("referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.scheme and parsed.netloc:
                origin = f"{parsed.scheme}://{parsed.netloc}"

    # Allow server-to-server/test calls when Host matches allowed_origin or in test client without Origin,
    # unless Origin header is explicitly present and mismatched.
    if origin is None:
        # In browser requests, Origin is sent on POST/PATCH/DELETE. Allow missing Origin only for TestClient/CLI if Host is local.
        host = request.headers.get("host", "")
        if host and host not in ("testserver", "localhost:3000", "localhost:8000", "127.0.0.1:3000", "127.0.0.1:8000", "localhost"):
            raise api_error(403, "FORBIDDEN_ORIGIN", "Origin validation failed.", request)
        return

    allowed = {o.strip().rstrip("/") for o in settings.allowed_origin.split(",") if o.strip()}
    # Also trust the request's own host origin when behind same-origin proxy
    host = request.headers.get("host")
    if host:
        scheme = request.headers.get("x-forwarded-proto", request.url.scheme or "http")
        allowed.add(f"{scheme}://{host}")
        allowed.add(f"https://{host}")
        allowed.add(f"http://{host}")

    if origin.rstrip("/") not in allowed:
        raise api_error(403, "FORBIDDEN_ORIGIN", "Cross-origin write request rejected.", request)


class AuthContext:
    def __init__(self, user: User, session: SessionRecord, raw_sid: str) -> None:
        self.user = user
        self.session = session
        self.raw_sid = raw_sid


def require_staff(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    cookie_name = get_cookie_name()
    raw_sid = request.cookies.get(cookie_name)
    if not raw_sid and cookie_name in ("__Host-sid", "socmind_sid"):
        raw_sid = request.cookies.get("__Host-sid") or request.cookies.get("socmind_sid")
    if not raw_sid:
        raise api_error(401, "UNAUTHORIZED", "Authentication required.", request)

    token_hash = digest_token(raw_sid)
    rec = db.scalar(select(SessionRecord).where(SessionRecord.token_digest == token_hash))
    now = datetime.now(timezone.utc)
    if rec is None or rec.expires_at <= now or rec.revoked_at is not None:
        if rec is not None and rec.expires_at <= now:
            db.delete(rec)
            db.commit()
        raise api_error(401, "SESSION_EXPIRED", "Session expired or invalid. Please sign in.", request)

    user = db.get(User, rec.user_id)
    if user is None or not user.active or user.pending_approval:
        raise api_error(401, "ACCOUNT_DISABLED", "Account is inactive.", request)

    rec.seen_at = now
    db.add(rec)
    db.commit()
    return AuthContext(user=user, session=rec, raw_sid=raw_sid)


def require_analyst(request: Request, ctx: AuthContext = Depends(require_staff)) -> AuthContext:
    if ctx.user.role not in ("analyst", "admin"):
        raise api_error(403, "FORBIDDEN", "SOC Analyst or Administrator privileges required.", request)
    return ctx


def require_admin(request: Request, ctx: AuthContext = Depends(require_staff)) -> AuthContext:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Administrator privileges required.", request)
    return ctx


def require_csrf(request: Request, ctx: AuthContext = Depends(require_staff)) -> AuthContext:
    check_same_origin(request)
    token = request.headers.get("x-csrf-token")
    if not token:
        raise api_error(403, "CSRF_MISSING", "Missing X-CSRF-Token header.", request)
    if not secrets.compare_digest(digest_token(token), ctx.session.csrf_digest):
        raise api_error(403, "CSRF_INVALID", "Invalid anti-forgery token.", request)
    return ctx


def require_csrf_analyst(request: Request, ctx: AuthContext = Depends(require_csrf)) -> AuthContext:
    if ctx.user.role not in ("analyst", "admin"):
        raise api_error(403, "FORBIDDEN", "Read-only viewer role cannot modify SOC records.", request)
    return ctx


def create_user_session(
    db: Session,
    user: User,
    *,
    request: Request | None = None,
    remember_me: bool = False,
) -> tuple[str, str, datetime]:
    settings = get_settings()
    raw_sid, raw_csrf = new_session_tokens()
    now = datetime.now(timezone.utc)
    ttl = timedelta(days=settings.remember_me_ttl_days) if remember_me else timedelta(hours=settings.session_ttl_hours)
    expires_at = now + ttl
    ip_addr = request.client.host if request and request.client else None
    ua = (request.headers.get("user-agent") or "")[:300] if request else None
    rec = SessionRecord(
        id=uuid.uuid4(),
        token_digest=digest_token(raw_sid),
        user_id=user.id,
        csrf_digest=digest_token(raw_csrf),
        ip_address=ip_addr,
        user_agent=ua or None,
        remember_me=remember_me,
        created_at=now,
        seen_at=now,
        expires_at=expires_at,
    )
    db.add(rec)
    db.flush()
    return raw_sid, raw_csrf, expires_at
