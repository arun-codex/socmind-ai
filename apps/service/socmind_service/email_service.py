"""Optional SMTP email service for SOCMind AI authentication workflows.

Strict honesty & security properties:
- Disabled by default (SMTP_ENABLED=false).
- Never simulates successful email delivery when SMTP is unconfigured.
- Never logs passwords, verification tokens, or reset tokens.
"""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from socmind_service.config import get_settings


def smtp_is_configured() -> bool:
    s = get_settings()
    return bool(s.smtp_enabled and s.smtp_host.strip() and s.smtp_from_email.strip())


def smtp_status() -> dict[str, object]:
    s = get_settings()
    configured = smtp_is_configured()
    return {
        "configured": configured,
        "enabled": bool(s.smtp_enabled),
        "reason": None if configured else "SMTP email delivery is not configured on this server.",
    }


def _send_email(*, to_email: str, subject: str, body_text: str) -> None:
    if not smtp_is_configured():
        raise RuntimeError("Email delivery is unavailable because SMTP is not configured.")

    s = get_settings()
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = s.smtp_from_email.strip()
    msg["To"] = to_email.strip()
    msg.set_content(body_text)

    timeout = max(3, min(30, s.smtp_timeout_seconds))
    context = ssl.create_default_context()
    with smtplib.SMTP(s.smtp_host.strip(), s.smtp_port, timeout=timeout) as server:
        server.ehlo()
        if s.smtp_use_tls:
            server.starttls(context=context)
            server.ehlo()
        if s.smtp_username and s.smtp_password:
            server.login(s.smtp_username, s.smtp_password)
        server.send_message(msg)


def send_verification_email(*, to_email: str, full_name: str | None, verify_url: str) -> None:
    name = (full_name or "there").strip()
    _send_email(
        to_email=to_email,
        subject="Verify your SOCMind AI email address",
        body_text=(
            f"Hello {name},\n\n"
            f"Please verify your email address for SOCMind AI by opening the link below:\n"
            f"{verify_url}\n\n"
            f"This link is single-use and expires automatically. "
            f"If you did not create this account, you can safely ignore this message.\n"
        ),
    )


def send_password_reset_email(*, to_email: str, full_name: str | None, reset_url: str) -> None:
    name = (full_name or "there").strip()
    _send_email(
        to_email=to_email,
        subject="SOCMind AI password reset request",
        body_text=(
            f"Hello {name},\n\n"
            f"A password reset was requested for your SOCMind AI account.\n"
            f"Use this single-use link to choose a new password:\n"
            f"{reset_url}\n\n"
            f"If you did not request a password reset, you can safely ignore this email.\n"
        ),
    )


def send_security_notification(*, to_email: str, full_name: str | None, subject: str, message: str) -> None:
    if not smtp_is_configured():
        return
    name = (full_name or "there").strip()
    _send_email(
        to_email=to_email,
        subject=f"SOCMind AI · {subject}",
        body_text=f"Hello {name},\n\n{message}\n",
    )
