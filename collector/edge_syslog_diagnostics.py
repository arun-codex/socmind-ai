"""Bounded, metadata-only Syslog diagnostics and conservative category mapping."""
from __future__ import annotations

import re
import time
from collections import Counter

# Fixture-based mappings, not a verified Airtel proprietary event schema.
# Specific protocol markers first; generic text must not imply an attack.
RULES = (
    ("dhcp_server", r"\b(?:DHCPACK|DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPNAK|DHCPRELEASE|dnsmasq-dhcp|udhcpd|dhcpd)\b"),
    ("wan_dhcp", r"\b(?:udhcpc|dhcpc|pppd|pppoe|ipcp|wan[-_ ]dhcp|wan[-_ ]link)\b"),
    ("wlan", r"\b(?:hostapd|wlan[0-9]*|wireless|wi-?fi|AP-STA-(?:CONNECTED|DISCONNECTED)|deauth(?:entication)?|disassoc(?:iation)?)\b"),
    ("remote_mgmt", r"\b(?:cwmp|tr[-_ ]?069|tr[-_ ]?369|usp agent|remote management|web login|admin login)\b"),
    ("firewall", r"\b(?:iptables|nftables|firewall|netfilter|packet drop|packet rejected|SYN flood)\b"),
    ("nat", r"\b(?:nat|snat|dnat|masquerade|port forwarding)\b"),
    ("ntp", r"\b(?:ntpd|ntp|sntp|clock sync)\b"),
    ("ddns", r"\b(?:ddns|dyndns|inadyn)\b"),
    ("maintenance", r"\b(?:reboot|sysinit|firmware update|system restart|maintenance)\b"),
)
RULES = tuple((cat, re.compile(pattern,re.I)) for cat,pattern in RULES)


def classify(raw: bytes, fallback: str) -> str:
    text = raw.decode("utf-8", "replace")
    return next((cat for cat, pattern in RULES if pattern.search(text)), fallback)


def invalid_reason(raw: bytes) -> str | None:
    if not raw or not raw.strip():
        return "empty"
    if len(raw) > 8192:
        return "oversize"
    if raw.startswith(b"<"):
        m = re.match(rb"^<(\d{1,3})>", raw)
        if not m or int(m[1]) > 191:
            return "invalid_pri"
    # A trailing NUL is a common framing artifact; interior binary is not.
    body = raw.rstrip(b"\x00")
    if any(b < 32 and b not in (9,10,13) for b in body):
        return "binary"
    if not re.search(rb"[A-Za-z0-9]", body):
        return "malformed"
    return None


class BurstLimiter:
    """Token bucket: bounded burst, monotonic refill, bounded source state."""
    def __init__(self, rate=50, burst=200, max_sources=8):
        if not 1 <= rate <= 500 or not 1 <= burst <= 1000 or not 1 <= max_sources <= 64:
            raise ValueError("Invalid rate/burst/source limits")
        self.rate, self.burst, self.max_sources = rate, burst, max_sources
        self.state = {}

    def allow(self, source, now=None):
        now = time.monotonic() if now is None else now
        if source not in self.state and len(self.state) >= self.max_sources:
            return False
        tokens, previous = self.state.get(source, (float(self.burst), now))
        tokens = min(self.burst, tokens + max(0, now-previous)*self.rate)
        accepted = tokens >= 1
        self.state[source] = (tokens - int(accepted), max(previous, now))
        return accepted


class Diagnostics:
    def __init__(self):
        self.counts = Counter()
        self.categories = Counter()

    def record(self, reason, dropped=0, category=None):
        if reason == "idle":
            return
        self.counts[reason] += 1
        self.counts["capacity_dropped"] += dropped
        if reason == "accepted" and category:
            self.categories[category] += 1

    def report(self):
        rejected = sum(n for k,n in self.counts.items() if k.startswith("reject_"))
        return {"accepted": self.counts["accepted"], "duplicate": self.counts["duplicate"],
                "rejected": rejected, "capacity_dropped": self.counts["capacity_dropped"],
                "rejection_reasons": {k.removeprefix("reject_"):v for k,v in self.counts.items() if k.startswith("reject_")},
                "categories": dict(self.categories)}
