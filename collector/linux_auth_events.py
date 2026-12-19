#!/usr/bin/env python3
"""SOCMind AI 4.0 — Phase 4.6 Linux Auth/SSH/sudo/UFW Event Parser.

Extracts ONLY sanitized security event summaries from auth.log / journald lines.
Never reads or transmits passwords, keystrokes, personal files, or credentials.
Preserves each event's original timestamp normalized to UTC, and tracks file
identity (dev, inode) + byte offset so log rotation/replacement never skips lines.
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

_ISO_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
_SYSLOG_PREFIX_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def _idem(asset_id: str, event_type: str, line: str) -> str:
    return hashlib.sha256(f"{asset_id}|{event_type}|{line}".encode("utf-8")).hexdigest()[:48]


def extract_line_timestamp(line: str, fallback: str | None = None) -> str:
    """Extract original timestamp from ISO-8601 or syslog prefix and normalize to UTC ISO-8601."""
    stripped = line.lstrip()
    m_iso = _ISO_PREFIX_RE.match(stripped)
    if m_iso:
        raw = m_iso.group(1).replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    m_sys = _SYSLOG_PREFIX_RE.match(stripped)
    if m_sys:
        now = datetime.now(timezone.utc)
        try:
            dt = datetime.strptime(f"{now.year} {m_sys.group(1)}", "%Y %b %d %H:%M:%S")
            dt = dt.replace(tzinfo=timezone.utc)
            return dt.isoformat()
        except ValueError:
            pass
    return fallback or datetime.now(timezone.utc).isoformat()


def parse_auth_line(asset_id: str, line: str, recorded_at: str | None = None) -> dict[str, Any] | None:
    ts = extract_line_timestamp(line, fallback=recorded_at)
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


def load_checkpoint_state(path: Path) -> dict[str, int | None]:
    if not path.exists():
        return {"offset": 0, "inode": None, "dev": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {
            "offset": int(data.get("offset", 0)),
            "inode": int(data["inode"]) if data.get("inode") is not None else None,
            "dev": int(data["dev"]) if data.get("dev") is not None else None,
        }
    except (OSError, ValueError, json.JSONDecodeError, TypeError):
        return {"offset": 0, "inode": None, "dev": None}


def save_checkpoint_state(path: Path, offset: int, inode: int | None, dev: int | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"offset": int(offset), "inode": inode, "dev": dev}), encoding="utf-8")
    tmp.replace(path)


def load_checkpoint(path: Path) -> int:
    return int(load_checkpoint_state(path)["offset"] or 0)


def save_checkpoint(path: Path, offset: int) -> None:
    save_checkpoint_state(path, offset, None, None)
