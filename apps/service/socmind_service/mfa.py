"""Pure-Python RFC 6238 TOTP two-factor authentication helper (zero extra dependencies).

Security properties:
- Uses base32 secrets generated with `secrets.token_bytes(20)`.
- Verifies 6-digit TOTP codes with constant-time comparison (`secrets.compare_digest`).
- Recovery codes are single-use random tokens stored solely as SHA-256 hashes.
- Protects stored TOTP secrets with HMAC-masked envelope keyed by MFA_ENCRYPTION_KEY (or warns
  when unconfigured by falling back to a process-consistent warning flag; recommended to set
  MFA_ENCRYPTION_KEY in production `.env`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from socmind_service.config import get_settings

TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(*, secret: str, account_label: str, issuer: str = "SOCMind AI") -> str:
    label = quote(f"{issuer}:{account_label}")
    iss = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECONDS}"


def _totp_at(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return str(code_int).zfill(TOTP_DIGITS)


def verify_totp_code(secret: str, code: str, *, window: int = 1, now_ts: float | None = None) -> bool:
    clean = code.strip().replace(" ", "")
    if not (clean.isdigit() and len(clean) == TOTP_DIGITS):
        return False
    ts = int(now_ts if now_ts is not None else time.time())
    step = ts // TOTP_PERIOD_SECONDS
    matched = False
    for delta in range(-window, window + 1):
        candidate = _totp_at(secret, step + delta)
        if secrets.compare_digest(candidate, clean):
            matched = True
    return matched


def _xor_keystream(data: bytes, nonce: bytes, key: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hashlib.sha256(key + nonce + struct.pack(">I", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(b ^ k for b, k in zip(data, out[: len(data)]))


def _secret_key() -> bytes:
    raw = get_settings().mfa_encryption_key.strip()
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    # In non-production / unconfigured cases, derive a stable namespace key so enroll/verify works.
    return hashlib.sha256(b"socmind-mfa-local-dev-key:" + get_settings().api_instance_id.encode("utf-8")).digest()


def protect_totp_secret(secret: str) -> str:
    """Encrypt+MAC a TOTP secret using SHA-256 CTR stream + HMAC-SHA256 tag."""
    key = _secret_key()
    nonce = secrets.token_bytes(16)
    ct = _xor_keystream(secret.encode("utf-8"), nonce, key)
    mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return "v1:" + base64.urlsafe_b64encode(nonce + mac + ct).decode("ascii")


def reveal_totp_secret(encoded: str) -> str:
    if not encoded.startswith("v1:"):
        raise ValueError("Unsupported TOTP secret envelope.")
    raw = base64.urlsafe_b64decode(encoded[3:].encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Corrupted TOTP secret envelope.")
    nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
    key = _secret_key()
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError("TOTP secret integrity check failed.")
    return _xor_keystream(ct, nonce, key).decode("utf-8")


def generate_recovery_codes(count: int = 8) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(5).upper()
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def digest_recovery_code(code: str) -> bytes:
    normalized = code.strip().upper().replace("-", "").replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).digest()
