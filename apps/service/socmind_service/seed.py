"""Idempotent local teaching lab seed command (reads credentials from environment)."""

from __future__ import annotations

import os
import secrets
import uuid
from sqlalchemy import select
from sqlalchemy.orm import Session

from socmind_service.config import get_settings
from socmind_service.db import session_scope
from socmind_service.models import Asset, LogSource, SourceHealth, User
from socmind_service.security import hash_password


def ensure_seed_data(db: Session, *, admin_password: str | None = None, analyst_password: str | None = None) -> None:
    settings = get_settings()

    # Seed trusted asset catalog: payroll (critical) and portal (ordinary)
    for asset_ref, critical in [("payroll", True), ("portal", False), ("vpn-gateway", True), ("web-api", False)]:
        existing_asset = db.get(Asset, asset_ref)
        if existing_asset is None:
            db.add(Asset(asset_ref=asset_ref, critical=critical))

    # Resolve passwords strictly from arguments or environment variables (no hardcoded secrets in source)
    resolved_admin_pw = admin_password or settings.seed_admin_password or os.environ.get("SEED_ADMIN_PASSWORD", "")
    resolved_analyst_pw = analyst_password or settings.seed_analyst_password or os.environ.get("SEED_ANALYST_PASSWORD", "")

    seeded_users: dict[str, User] = {}
    for handle, pw, role in [
        (settings.seed_admin_handle, resolved_admin_pw, "admin"),
        (settings.seed_analyst_handle, resolved_analyst_pw, "analyst"),
    ]:
        existing_user = db.scalar(select(User).where(User.handle == handle))
        if existing_user is not None:
            seeded_users[role] = existing_user
        elif pw:
            u = User(
                id=uuid.uuid4(),
                handle=handle,
                password_hash=hash_password(pw),
                role=role,
                active=True,
            )
            db.add(u)
            db.flush()
            seeded_users[role] = u

    # Seed default synthetic demo source if an admin user exists
    admin_user = seeded_users.get("admin")
    if admin_user is not None:
        demo_src = db.scalar(select(LogSource).where(LogSource.name == "Synthetic Demo Lab Generator"))
        if demo_src is None:
            src_id = uuid.uuid4()
            db.add(
                LogSource(
                    id=src_id,
                    name="Synthetic Demo Lab Generator",
                    source_type="synthetic",
                    data_mode="demo",
                    enabled=True,
                    status="connected",
                    config_json={"allowed_asset": "payroll,portal", "simulated_only": True},
                    created_by=admin_user.id,
                )
            )
            db.flush()
            db.add(SourceHealth(source_id=src_id, events_received=0, parsing_errors=0, avg_latency_ms=0.0))

    db.flush()


def main() -> None:
    settings = get_settings()
    admin_pw = settings.seed_admin_password or os.environ.get("SEED_ADMIN_PASSWORD", "")
    analyst_pw = settings.seed_analyst_password or os.environ.get("SEED_ANALYST_PASSWORD", "")

    generated = []
    if not admin_pw:
        admin_pw = secrets.token_urlsafe(14)
        generated.append((settings.seed_admin_handle, admin_pw))
    if not analyst_pw:
        analyst_pw = secrets.token_urlsafe(14)
        generated.append((settings.seed_analyst_handle, analyst_pw))

    with session_scope() as db:
        ensure_seed_data(db, admin_password=admin_pw, analyst_password=analyst_pw)

    print("Seed completed: assets and default synthetic source verified.")
    for handle, pw in generated:
        print(f"Generated one-time initial password for '{handle}': {pw}")


if __name__ == "__main__":
    main()
