#!/usr/bin/env python3
"""SOCMind AI 4.0 — Phase 4.6 Linux Auth/SSH/sudo/UFW Event Parser.

Extracts ONLY sanitized security event summaries from auth.log / journald lines.
Never reads or transmits passwords, keystrokes, personal files, or credentials.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SSH_FAIL_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([0-9a-fA-F.:]+)")
_SSH_OK_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F.:]+)")
_SUDO_RE = re.compile(r"sudo:\s+(\S+)\s*:")
_UFW_RE = re.compile(r"\[UFW BLOCK\].*?\bSRC=([0-9a-fA-F.:]+)")


def _idem(asset_id: str, event_type: str, line: str) -> str:
    return hashlib.sha256(f"{asset_id}|{event_type}|{line}".encode("utf-8")).hexdigest()[:48]


def parse_auth_line(asset_id: str, line: str, recorded_at: str | None = None) -> dict[str, Any] | None:
    ts = recorded_at or datetime.now(timezone.utc).isoformat()
    m = _SSH_FAIL_RE.search(line)
    if m:
        user, ip = m.group(1), m.group(2)
        return {
            "event_type": "ssh_auth_failure",
            "severity": "medium",
            "summary": f"Failed SSH login for user '{user}'",
            "source_ip": ip,
            "username": user,
            "recorded_at": ts,
            "idempotency_key": _idem(asset_id, "ssh_auth_failure", line),
        }
    m = _SSH_OK_RE.search(line)
    if m:
        user, ip = m.group(1), m.group(2)
        return {
            "event_type": "ssh_auth_success",
            "severity": "info",
            "summary": f"Accepted SSH login for user '{user}'",
            "source_ip": ip,
            "username": user,
            "recorded_at": ts,
            "idempotency_key": _idem(asset_id, "ssh_auth_success", line),
        }
    m = _UFW_RE.search(line)
    if m:
        ip = m.group(1)
        return {
            "event_type": "ufw_block",
            "severity": "low",
            "summary": "Firewall blocked inbound connection",
            "source_ip": ip,
            "username": None,
            "recorded_at": ts,
            "idempotency_key": _idem(asset_id, "ufw_block", line),
        }
    m = _SUDO_RE.search(line)
    if m:
        user = m.group(1)
        return {
            "event_type": "sudo_command",
            "severity": "info",
            "summary": f"sudo invocation by '{user}'",
            "source_ip": None,
            "username": user,
            "recorded_at": ts,
            "idempotency_key": _idem(asset_id, "sudo_command", line),
        }
    return None


def load_checkpoint(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        return int(json.loads(path.read_text(encoding="utf-8")).get("offset", 0))
    except (OSError, ValueError, json.JSONDecodeError):
        return 0


def save_checkpoint(path: Path, offset: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"offset": offset}), encoding="utf-8")
    tmp.replace(path)
