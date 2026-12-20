#!/usr/bin/env python3
"""SOCMind AI 6.1 — Native Router Policy Enforcement & Verification Adapter.

Security invariants:
- Never disables TLS verification. Supports independently trusted CA bundle
  (SOCMIND_ROUTER_CA_BUNDLE) or explicit owner-pinned SHA-256 certificate
  fingerprint verification.
- Never guesses router write endpoints, bypasses auth, or uses deauth/ARP spoofing.
- Always reads router policy state BEFORE and AFTER any write operation; reports
  'verified' ONLY when the post-change read confirms the requested state.
- Keeps automatic blocking disabled and protects gateway/collector/trusted MACs.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import ssl
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
FP_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_mac(mac: str) -> str:
    clean = mac.strip().lower().replace("-", ":")
    if not MAC_RE.fullmatch(clean):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return clean


def normalize_sha256_pin(pin: str) -> str:
    clean = pin.strip().lower().replace(":", "").replace(" ", "")
    if not FP_RE.fullmatch(clean):
        raise ValueError("Invalid SHA-256 certificate fingerprint pin")
    return clean


def verify_peer_cert_pin(host: str, port: int, expected_sha256: str, *, timeout: float = 5.0) -> bool:
    """Verify exact SHA-256 fingerprint of the router's leaf TLS certificate.

    Note: Does NOT bypass verification — explicitly validates the peer DER
    certificate digest in constant time against an owner-provided pin.
    """
    expected = normalize_sha256_pin(expected_sha256)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        return False
    actual = hashlib.sha256(der).hexdigest()
    return hmac.compare_digest(actual, expected)


@dataclass(frozen=True)
class PolicyState:
    blocked_macs: frozenset[str] = frozenset()
    quarantined_macs: frozenset[str] = frozenset()
    schedules: dict[str, dict] = field(default_factory=dict)
    bandwidth_limits_kbps: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class EnforcementResult:
    status: str  # verified | failed | unsupported | rejected
    verification_note: str
    before: PolicyState | None = None
    after: PolicyState | None = None


class RouterWriteTransport(Protocol):
    """Pluggable authenticated transport implemented ONLY after owner discovery."""

    def read_policy_state(self) -> PolicyState: ...
    def set_mac_blocked(self, mac: str, blocked: bool) -> None: ...
    def set_mac_quarantined(self, mac: str, quarantined: bool) -> None: ...
    def set_mac_schedule(self, mac: str, schedule: dict | None) -> None: ...
    def set_mac_bandwidth_limit(self, mac: str, limit_kbps: int | None) -> None: ...


class PauseTracker:
    """Tracks temporary internet suspensions for automatic restoration."""

    def __init__(self) -> None:
        self._pauses: dict[str, datetime] = {}

    def record_pause(self, mac: str, paused_until: datetime) -> None:
        if paused_until.tzinfo is None:
            raise ValueError("Timezone-aware paused_until required")
        self._pauses[normalize_mac(mac)] = paused_until.astimezone(timezone.utc)

    def clear_pause(self, mac: str) -> None:
        self._pauses.pop(normalize_mac(mac), None)

    def expired_macs(self, now: datetime | None = None) -> list[str]:
        ref = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        return sorted(m for m, until in self._pauses.items() if ref >= until)


class AirtelAAP4221ZYPolicyAdapter:
    """Policy enforcer with before/after verification, retries, and rollback."""

    def __init__(
        self,
        *,
        transport: RouterWriteTransport | None = None,
        protected_macs: set[str] | None = None,
        supported_capabilities: set[str] | None = None,
        max_retries: int = 2,
    ) -> None:
        self.transport = transport
        self.protected_macs = {normalize_mac(m) for m in (protected_macs or set())}
        self.supported_capabilities = set(supported_capabilities or set())
        self.max_retries = max(0, min(5, max_retries))
        self.pauses = PauseTracker()

    def discover_capabilities(self) -> list[dict]:
        note = (
            "Verified via owner-authenticated router transport."
            if self.transport is not None
            else "Awaiting owner-authenticated router session and trusted CA bundle / cert pin."
        )
        all_keys = (
            "mac_filtering",
            "device_block",
            "internet_pause",
            "access_schedule",
            "device_quarantine",
            "parental_control",
            "qos",
            "per_device_bandwidth_stats",
            "per_device_bandwidth_limit",
        )
        out = []
        for k in all_keys:
            if k in self.supported_capabilities and self.transport is not None:
                status = "supported"
            elif self.transport is not None:
                status = "unsupported"
            else:
                status = "pending_discovery"
            out.append({"capability_key": k, "status": status, "evidence_note": note})
        return out

    def _verify_matches(self, action: str, mac: str, payload: dict, state: PolicyState) -> bool:
        if action in ("block", "pause"):
            return mac in state.blocked_macs
        if action in ("unblock", "resume"):
            return mac not in state.blocked_macs
        if action == "quarantine":
            return mac in state.quarantined_macs
        if action == "unquarantine":
            return mac not in state.quarantined_macs
        if action == "schedule":
            return state.schedules.get(mac) == payload.get("schedule_json")
        if action == "bandwidth_limit":
            return state.bandwidth_limits_kbps.get(mac) == payload.get("bandwidth_limit_kbps")
        if action == "rollback":
            restore = payload.get("restore_state") or {}
            want_blocked = restore.get("access_state") in ("blocked", "paused")
            return (mac in state.blocked_macs) == want_blocked
        return False

    def _apply(self, action: str, mac: str, payload: dict) -> None:
        assert self.transport is not None
        if action in ("block", "pause"):
            self.transport.set_mac_blocked(mac, True)
        elif action in ("unblock", "resume"):
            self.transport.set_mac_blocked(mac, False)
        elif action == "quarantine":
            self.transport.set_mac_quarantined(mac, True)
        elif action == "unquarantine":
            self.transport.set_mac_quarantined(mac, False)
        elif action == "schedule":
            self.transport.set_mac_schedule(mac, payload.get("schedule_json"))
        elif action == "bandwidth_limit":
            self.transport.set_mac_bandwidth_limit(mac, payload.get("bandwidth_limit_kbps"))
        elif action == "rollback":
            restore = payload.get("restore_state") or {}
            want_blocked = restore.get("access_state") in ("blocked", "paused")
            self.transport.set_mac_blocked(mac, want_blocked)
            self.transport.set_mac_quarantined(mac, restore.get("access_state") == "quarantined")
            self.transport.set_mac_schedule(mac, restore.get("schedule_json"))
            self.transport.set_mac_bandwidth_limit(mac, restore.get("bandwidth_limit_kbps"))
        else:
            raise ValueError(f"Unsupported action: {action}")

    def execute_and_verify(self, command: dict, *, allow_live_writes: bool) -> EnforcementResult:
        action = str(command.get("action") or "")
        payload = command.get("payload_json") or {}
        if not allow_live_writes:
            return EnforcementResult(
                status="rejected",
                verification_note="Dry-run mode active (--allow-live-router-writes not set); router unchanged.",
            )
        try:
            mac = normalize_mac(str(command.get("mac_address") or ""))
        except ValueError as exc:
            return EnforcementResult(status="rejected", verification_note=str(exc))

        if action in ("block", "pause", "quarantine", "schedule", "bandwidth_limit") and mac in self.protected_macs:
            return EnforcementResult(
                status="rejected",
                verification_note=f"Protected device ({mac}); refusing restrictive action.",
            )

        if self.transport is None:
            return EnforcementResult(
                status="unsupported",
                verification_note="Native Airtel AAP4221ZY write transport not yet verified via owner login; refusing to simulate success.",
            )

        before = self.transport.read_policy_state()
        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                self._apply(action, mac, payload)
                after = self.transport.read_policy_state()
                if self._verify_matches(action, mac, payload, after):
                    return EnforcementResult(
                        status="verified",
                        verification_note=f"Post-change verification confirmed '{action}' for {mac} (attempt {attempt + 1}).",
                        before=before,
                        after=after,
                    )
                last_err = RuntimeError("Post-change router policy readback did not match target state")
            except Exception as exc:  # bounded retry
                last_err = exc
            if attempt < self.max_retries:
                time.sleep(0.05 * (2 ** attempt))

        # Best-effort rollback to 'before' state if verification failed
        try:
            if mac in before.blocked_macs:
                self.transport.set_mac_blocked(mac, True)
            else:
                self.transport.set_mac_blocked(mac, False)
        except Exception:
            pass
        return EnforcementResult(
            status="failed",
            verification_note=f"Verification failed after retries: {last_err}",
            before=before,
        )
