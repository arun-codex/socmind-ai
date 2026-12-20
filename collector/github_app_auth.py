"""GitHub App installation token manager with automatic renewal (backend-only).

Supports separate read-only vs. management GitHub Apps/installations.
Never logs, prints, or returns private keys or installation tokens in API output.
"""
from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx


@dataclass
class CachedToken:
    token: str
    expires_at: float

    def is_valid(self, *, skew_seconds: int = 120) -> bool:
        return bool(self.token) and (time.time() + skew_seconds) < self.expires_at


class GitHubAppTokenManager:
    """Automatic installation access token renewal helper (strict TLS)."""

    def __init__(self, *, app_id: str, installation_id: str, api_base: str = "https://api.github.com"):
        self.app_id = app_id.strip()
        self.installation_id = installation_id.strip()
        self.api_base = api_base.rstrip("/")
        self._cached: CachedToken | None = None

    @staticmethod
    def _parse_iso(ts: str) -> float:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()

    @staticmethod
    def build_jwt_payload(app_id: str, now: int | None = None) -> dict[str, int | str]:
        ts = int(time.time()) if now is None else now
        return {"iat": ts - 60, "exp": ts + 540, "iss": app_id}

    def get_token(self, signed_jwt: str, client: httpx.Client | None = None) -> str:
        if self._cached and self._cached.is_valid():
            return self._cached.token
        url = f"{self.api_base}/app/installations/{self.installation_id}/access_tokens"
        headers = {
            "Authorization": f"Bearer {signed_jwt}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "SOCMind-AI-6.3",
        }
        own_client = client is None
        http = client or httpx.Client(verify=True, trust_env=False, follow_redirects=False, timeout=10)
        try:
            r = http.post(url, headers=headers)
            r.raise_for_status()
            data = r.json()
            self._cached = CachedToken(token=data["token"], expires_at=self._parse_iso(data["expires_at"]))
            return self._cached.token
        finally:
            if own_client:
                http.close()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt_preview_unsigned(app_id: str) -> str:
    """Diagnostic helper returning base64url header.payload (no private key used)."""
    hdr = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pay = b64url(json.dumps(GitHubAppTokenManager.build_jwt_payload(app_id), separators=(",", ":")).encode())
    return f"{hdr}.{pay}"
