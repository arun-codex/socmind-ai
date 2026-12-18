"""Modular log-source adapters normalizing external schemas into SOCMind's common event contract."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SECRET_KEYS = {"password", "passwd", "secret", "token", "cookie", "authorization", "api_key", "session_id"}


@dataclass(frozen=True)
class NormalizedIngestEvent:
    event_ref: str
    occurred_at: datetime
    source_ip: str
    dest_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str | None
    category: str
    action: str
    outcome: str
    user_ref: str
    asset_ref: str
    hostname_alias: str | None
    severity: str
    metadata_json: dict[str, Any]


class AdapterValidationError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _parse_utc(ts_raw: Any) -> datetime:
    if not isinstance(ts_raw, str):
        raise AdapterValidationError("INVALID_TIMESTAMP", "occurred_at must be an ISO-8601 string with timezone.")
    s = ts_raw.strip()
    if not (s.endswith("Z") or re.search(r"[+-]\d{2}:\d{2}$", s)):
        raise AdapterValidationError("MISSING_TIMEZONE", "occurred_at must include an explicit timezone.")
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError as exc:
        raise AdapterValidationError("INVALID_TIMESTAMP", "Invalid ISO-8601 timestamp.") from exc


def _parse_ip(ip_raw: Any, field: str = "source_ip") -> str:
    if not isinstance(ip_raw, str) or "/" in ip_raw:
        raise AdapterValidationError("INVALID_IP", f"{field} must be a single IPv4 or IPv6 address without CIDR.")
    try:
        return str(ipaddress.ip_address(ip_raw.strip()))
    except ValueError as exc:
        raise AdapterValidationError("INVALID_IP", f"Invalid IP address in {field}.") from exc


def _parse_port(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        p = int(val)
        if 1 <= p <= 65535:
            return p
    except (TypeError, ValueError):
        pass
    raise AdapterValidationError("INVALID_PORT", "Port must be an integer between 1 and 65535.")


def _sanitize_metadata(raw: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for k, v in raw.items():
        if str(k).lower() in SECRET_KEYS:
            continue
        if isinstance(v, (str, int, float, bool)) or v is None:
            clean[str(k)[:48]] = v[:200] if isinstance(v, str) else v
    return clean


def _safe_id(val: Any, field: str, fallback: str | None = None) -> str:
    s = str(val).strip() if val is not None else ""
    if not s and fallback:
        return fallback
    if not ID_RE.match(s):
        raise AdapterValidationError("INVALID_IDENTIFIER", f"Invalid {field} format.")
    return s


def normalize_record(
    source_type: str,
    raw: dict[str, Any],
    known_assets: set[str],
    default_asset: str = "portal",
) -> NormalizedIngestEvent:
    """Normalize a raw event record using the matching source adapter."""
    if not isinstance(raw, dict):
        raise AdapterValidationError("INVALID_RECORD", "Event payload must be a JSON object.")

    if source_type in ("csv_json", "ingest_api", "app_auth", "synthetic"):
        event_ref = _safe_id(raw.get("event_ref"), "event_ref")
        occurred_at = _parse_utc(raw.get("occurred_at"))
        source_ip = _parse_ip(raw.get("source_ip"), "source_ip")
        dest_ip = _parse_ip(raw["dest_ip"], "dest_ip") if raw.get("dest_ip") else None
        src_port = _parse_port(raw.get("src_port"))
        dst_port = _parse_port(raw.get("dst_port"))
        protocol = str(raw["protocol"]).lower()[:16] if raw.get("protocol") else None
        user_ref = _safe_id(raw.get("user_ref"), "user_ref")
        asset_ref = _safe_id(raw.get("asset_ref", default_asset), "asset_ref")
        if asset_ref not in known_assets:
            raise AdapterValidationError("UNKNOWN_ASSET", f"Unknown asset_ref '{asset_ref}'.")
        outcome = str(raw.get("outcome", "")).lower()
        if outcome not in ("failure", "success"):
            raise AdapterValidationError("INVALID_OUTCOME", "outcome must be 'failure' or 'success'.")
        category = str(raw.get("category") or "authentication")[:64]
        action = str(raw.get("action") or "login")[:64]
        hostname = str(raw["hostname_alias"])[:128] if raw.get("hostname_alias") else None
        severity = str(raw.get("severity") or ("medium" if outcome == "failure" else "informational"))[:24]
        meta = _sanitize_metadata(raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {})
        return NormalizedIngestEvent(
            event_ref=event_ref,
            occurred_at=occurred_at,
            source_ip=source_ip,
            dest_ip=dest_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            category=category,
            action=action,
            outcome=outcome,
            user_ref=user_ref,
            asset_ref=asset_ref,
            hostname_alias=hostname,
            severity=severity,
            metadata_json=meta,
        )

    if source_type == "linux_auth":
        # Normalized Linux auth / SSH record
        event_ref = _safe_id(raw.get("event_ref") or raw.get("syslog_id"), "event_ref")
        occurred_at = _parse_utc(raw.get("occurred_at") or raw.get("timestamp"))
        source_ip = _parse_ip(raw.get("source_ip") or raw.get("rhost"), "source_ip")
        user_ref = _safe_id(raw.get("user_ref") or raw.get("user"), "user_ref")
        asset_ref = _safe_id(raw.get("asset_ref") or default_asset, "asset_ref")
        if asset_ref not in known_assets:
            raise AdapterValidationError("UNKNOWN_ASSET", f"Unknown asset_ref '{asset_ref}'.")
        status_raw = str(raw.get("outcome") or raw.get("status") or "").lower()
        outcome = "success" if status_raw in ("success", "accepted", "ok") else "failure" if status_raw in ("failure", "failed", "invalid") else ""
        if not outcome:
            raise AdapterValidationError("INVALID_OUTCOME", "Unrecognized Linux auth outcome.")
        return NormalizedIngestEvent(
            event_ref=event_ref,
            occurred_at=occurred_at,
            source_ip=source_ip,
            dest_ip=_parse_ip(raw["dest_ip"], "dest_ip") if raw.get("dest_ip") else None,
            src_port=_parse_port(raw.get("src_port")),
            dst_port=_parse_port(raw.get("dst_port") or 22),
            protocol="ssh",
            category="linux_auth",
            action=str(raw.get("service") or "sshd")[:64],
            outcome=outcome,
            user_ref=user_ref,
            asset_ref=asset_ref,
            hostname_alias=str(raw.get("host") or "")[:128] or None,
            severity="medium" if outcome == "failure" else "informational",
            metadata_json=_sanitize_metadata({"auth_method": raw.get("method")}),
        )

    if source_type == "web_access":
        event_ref = _safe_id(raw.get("event_ref") or raw.get("request_id"), "event_ref")
        occurred_at = _parse_utc(raw.get("occurred_at") or raw.get("timestamp"))
        source_ip = _parse_ip(raw.get("source_ip") or raw.get("client_ip"), "source_ip")
        user_ref = _safe_id(raw.get("user_ref") or raw.get("actor_alias") or "anon", "user_ref")
        asset_ref = _safe_id(raw.get("asset_ref") or default_asset, "asset_ref")
        if asset_ref not in known_assets:
            raise AdapterValidationError("UNKNOWN_ASSET", f"Unknown asset_ref '{asset_ref}'.")
        code = int(raw.get("http_status", 401 if raw.get("outcome") == "failure" else 200))
        outcome = "failure" if (code in (401, 403, 429) or raw.get("outcome") == "failure") else "success"
        return NormalizedIngestEvent(
            event_ref=event_ref,
            occurred_at=occurred_at,
            source_ip=source_ip,
            dest_ip=None,
            src_port=None,
            dst_port=_parse_port(raw.get("dst_port") or 443),
            protocol="https",
            category="web_access",
            action=f"{str(raw.get('method', 'POST'))[:8]} {str(raw.get('path', '/login'))[:40]}",
            outcome=outcome,
            user_ref=user_ref,
            asset_ref=asset_ref,
            hostname_alias=str(raw.get("vhost") or "")[:128] or None,
            severity="medium" if outcome == "failure" else "informational",
            metadata_json=_sanitize_metadata({"http_status": code}),
        )

    if source_type == "firewall":
        event_ref = _safe_id(raw.get("event_ref") or raw.get("log_id"), "event_ref")
        occurred_at = _parse_utc(raw.get("occurred_at") or raw.get("timestamp"))
        source_ip = _parse_ip(raw.get("source_ip") or raw.get("src_ip"), "source_ip")
        dest_ip = _parse_ip(raw["dest_ip"], "dest_ip") if raw.get("dest_ip") else None
        asset_ref = _safe_id(raw.get("asset_ref") or default_asset, "asset_ref")
        if asset_ref not in known_assets:
            raise AdapterValidationError("UNKNOWN_ASSET", f"Unknown asset_ref '{asset_ref}'.")
        fw_action = str(raw.get("action") or "deny").lower()
        outcome = "failure" if fw_action in ("deny", "drop", "block", "reject", "failure") else "success"
        return NormalizedIngestEvent(
            event_ref=event_ref,
            occurred_at=occurred_at,
            source_ip=source_ip,
            dest_ip=dest_ip,
            src_port=_parse_port(raw.get("src_port")),
            dst_port=_parse_port(raw.get("dst_port")),
            protocol=str(raw.get("protocol") or "tcp").lower()[:16],
            category="firewall",
            action=fw_action[:64],
            outcome=outcome,
            user_ref=_safe_id(raw.get("user_ref") or "netflow", "user_ref"),
            asset_ref=asset_ref,
            hostname_alias=None,
            severity="medium" if outcome == "failure" else "informational",
            metadata_json=_sanitize_metadata({"rule": raw.get("fw_rule")}),
        )

    raise AdapterValidationError("UNSUPPORTED_SOURCE_TYPE", f"Unsupported source type '{source_type}'.")
