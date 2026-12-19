"""Interactive owner-operated CLI to create or update a personal administrator account.

Security properties:
- Prompts interactively for email and password via masked terminal input (getpass).
- Never accepts passwords via command-line flags or environment variables.
- Never prints or logs the password.
- Refuses to overwrite an existing administrator account unless --allow-update is explicitly passed.
- Records a sanitized append-only audit log entry.
"""

from __future__ import annotations

import argparse
import getpass
import re
import sys
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import session_scope
from socmind_service.models import User
from socmind_service.security import hash_password, validate_password_strength, verify_password

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SOCMind AI interactive administrator account setup (masked password entry only)."
    )
    parser.add_argument("--username", required=True, help="Administrator username (e.g. arun).")
    parser.add_argument("--full-name", required=True, help="Full name (e.g. 'Arun Singh').")
    parser.add_argument(
        "--confirm-project",
        required=True,
        help="Must match active API_INSTANCE_ID (e.g. azure-prod) to prevent cross-environment mistakes.",
    )
    parser.add_argument(
        "--allow-update",
        action="store_true",
        help="Explicitly allow updating an existing account with the same username.",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    if args.confirm_project.strip() != settings.api_instance_id.strip():
        print(
            f"REFUSED: --confirm-project '{args.confirm_project}' does not match active API_INSTANCE_ID '{settings.api_instance_id}'.",
            file=sys.stderr,
        )
        return 2

    if not sys.stdin.isatty():
        print("REFUSED: Interactive terminal required for private email and password entry.", file=sys.stderr)
        return 2

    email = input(f"Email address for '{args.username}': ").strip().lower()
    if not _EMAIL_RE.match(email):
        print("ABORTED: Invalid email address format.", file=sys.stderr)
        return 1

    pw1 = getpass.getpass(f"New password for '{args.username}' (min 12 chars, upper/lower/digit/symbol): ")
    pw2 = getpass.getpass("Confirm password: ")
    if pw1 != pw2:
        print("ABORTED: Passwords did not match. No changes made.", file=sys.stderr)
        return 1

    pw_errors = validate_password_strength(pw1)
    if pw_errors:
        print(f"ABORTED: {pw_errors[0]}", file=sys.stderr)
        return 1

    username = args.username.strip().lower()
    now = datetime.now(timezone.utc)
    pw_hash = hash_password(pw1)
    if not verify_password(pw_hash, pw1):
        print("ABORTED: Password hash verification failed.", file=sys.stderr)
        return 1

    with session_scope() as db:
        existing = db.scalar(select(User).where(User.handle == username))
        if existing is not None and not args.allow_update:
            print(
                f"REFUSED: Account '{username}' already exists (role={existing.role}). "
                f"Re-run with --allow-update only if you explicitly approve updating it.",
                file=sys.stderr,
            )
            return 2

        email_owner = db.scalar(select(User).where(func.lower(User.email) == email))
        if email_owner is not None and (existing is None or email_owner.id != existing.id):
            print("REFUSED: That email address is already assigned to another account.", file=sys.stderr)
            return 2

        if existing is None:
            user = User(
                id=uuid.uuid4(),
                handle=username,
                full_name=args.full_name.strip(),
                email=email,
                password_hash=pw_hash,
                role="admin",
                active=True,
                pending_approval=False,
                email_verified_at=now,
                created_at=now,
                updated_at=now,
            )
            db.add(user)
            action = "admin.bootstrap_created"
        else:
            existing.full_name = args.full_name.strip()
            existing.email = email
            existing.password_hash = pw_hash
            existing.role = "admin"
            existing.active = True
            existing.pending_approval = False
            existing.email_verified_at = existing.email_verified_at or now
            existing.failed_login_attempts = 0
            existing.locked_until = None
            existing.updated_at = now
            db.add(existing)
            user = existing
            action = "admin.bootstrap_updated"

        db.flush()
        rid = uuid.uuid4()
        record_audit(
            db,
            actor_id=None,
            action=action,
            target_type="user",
            target_id=str(user.id),
            request_id=rid,
            outcome="success",
            change_summary={"method": "interactive_admin_bootstrap_cli", "role": "admin"},
        )

    print(f"SUCCESS: Administrator account '{username}' is ready (audit_ref={rid}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
