"""Owner-operated local account password recovery CLI for SOCMind AI.

Security properties:
- Never exposes a public HTTP reset endpoint or hardcoded master password.
- Never accepts passwords on command-line arguments (masked interactive prompt only).
- Requires explicit target project/database confirmation to prevent cross-project mistakes.
- Preserves role and active status, revokes ONLY the target user's sessions, writes a
  sanitized append-only audit entry, and verifies the stored Argon2id hash before commit.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import uuid

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import session_scope
from socmind_service.models import SessionRecord, User
from socmind_service.security import hash_password, verify_password

MIN_PASSWORD_LEN = 12


def recover_account_password(
    db: Session,
    *,
    handle: str,
    new_password: str,
    confirm_label: str,
    expected_label: str,
    reason: str = "owner_local_recovery",
) -> dict[str, object]:
    """Rotate one account's password locally, revoke its sessions, preserve role, and audit safely."""
    clean_handle = handle.strip()
    if not clean_handle:
        raise ValueError("Handle must not be empty.")
    if confirm_label.strip() != expected_label.strip():
        raise ValueError(
            f"Target mismatch: confirmed '{confirm_label}' does not match active workspace '{expected_label}'."
        )
    if len(new_password) < MIN_PASSWORD_LEN:
        raise ValueError(f"New password must be at least {MIN_PASSWORD_LEN} characters long.")

    user = db.scalar(select(User).where(User.handle == clean_handle))
    if user is None:
        raise LookupError(f"No account found for handle '{clean_handle}'.")

    preserved_role = user.role
    preserved_active = user.active
    new_hash = hash_password(new_password)
    if not verify_password(new_hash, new_password):
        raise RuntimeError("Password hash self-verification failed; aborting with no changes.")

    user.password_hash = new_hash
    db.add(user)

    # Revoke ONLY the target account's active sessions
    revoke_result = db.execute(delete(SessionRecord).where(SessionRecord.user_id == user.id))
    revoked_sessions = int(revoke_result.rowcount or 0)

    rid = uuid.uuid4()
    record_audit(
        db,
        actor_id=None,
        action="account.password_recovered",
        target_type="user",
        target_id=str(user.id),
        request_id=rid,
        outcome="success",
        change_summary={
            "method": "owner_local_cli",
            "reason": reason[:64],
            "role_preserved": preserved_role,
            "active_preserved": preserved_active,
            "sessions_revoked": revoked_sessions,
        },
    )
    db.flush()

    # Re-verify persisted record
    refreshed = db.get(User, user.id)
    if refreshed is None or refreshed.role != preserved_role or not verify_password(refreshed.password_hash, new_password):
        raise RuntimeError("Post-update account verification failed; transaction rolled back.")

    return {
        "handle": clean_handle,
        "role_preserved": preserved_role,
        "active_preserved": preserved_active,
        "sessions_revoked": revoked_sessions,
        "audit_request_id": str(rid),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SOCMind AI owner-operated local password recovery (masked prompt only; no HTTP endpoint)."
    )
    parser.add_argument("--handle", required=True, help="Exact staff handle to recover.")
    parser.add_argument(
        "--confirm-project",
        required=True,
        help="Must match active API_INSTANCE_ID (e.g., p37-lab) to prevent cross-project updates.",
    )
    parser.add_argument("--reason", default="owner_local_recovery", help="Short sanitized audit reason.")
    args = parser.parse_args(argv)

    settings = get_settings()
    if args.confirm_project.strip() != settings.api_instance_id.strip():
        print(
            f"REFUSED: --confirm-project '{args.confirm_project}' does not match active API_INSTANCE_ID '{settings.api_instance_id}'.",
            file=sys.stderr,
        )
        return 2

    if not sys.stdin.isatty():
        print("REFUSED: Interactive terminal required for masked password entry.", file=sys.stderr)
        return 2

    pw1 = getpass.getpass(f"New password for '{args.handle}' (min {MIN_PASSWORD_LEN} chars): ")
    pw2 = getpass.getpass("Confirm new password: ")
    if pw1 != pw2:
        print("ABORTED: Passwords did not match. No changes made.", file=sys.stderr)
        return 1

    with session_scope() as db:
        summary = recover_account_password(
            db,
            handle=args.handle,
            new_password=pw1,
            confirm_label=args.confirm_project,
            expected_label=settings.api_instance_id,
            reason=args.reason,
        )
    print(
        f"Recovered '{summary['handle']}' "
        f"(role={summary['role_preserved']}, active={summary['active_preserved']}, "
        f"sessions_revoked={summary['sessions_revoked']}, audit_ref={summary['audit_request_id']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
