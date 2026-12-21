"""GitHub App installation token manager with automatic renewal (backend-only).

Supports separate read-only vs. management GitHub Apps/installations.
Uses system `openssl dgst -sha256 -sign` so zero extra crypto packages are required
and private key bytes are never loaded into Python logs or tracebacks.
"""
from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt_preview_unsigned(app_id: str, now: int | None = None) -> str:
    """Return base64url header.payload (no private key used)."""
    hdr = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pay = b64url(json.dumps(GitHubAppTokenManager.build_jwt_payload(app_id, now=now), separators=(",", ":")).encode())
    return f"{hdr}.{pay}"


def sign_app_jwt_openssl(app_id: str, private_key_path: str | Path, *, now: int | None = None) -> str:
    """Sign an RS256 GitHub App JWT using openssl without exposing key contents."""
    key_path = Path(private_key_path)
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("GitHub App private key file must be a regular non-symlink file")
    if stat.S_IMODE(key_path.stat().st_mode) & 0o077:
        raise ValueError("GitHub App private key file must have private permissions (chmod 600)")
    signing_input = jwt_preview_unsigned(app_id, now=now).encode("ascii")
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=signing_input,
        capture_output=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        raise RuntimeError("Failed to sign GitHub App JWT with openssl")
    return f"{signing_input.decode('ascii')}.{b64url(proc.stdout)}"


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
            "User-Agent": "SOCMind-AI-6.3.1",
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

    def get_installation_token(self, private_key_path: str | Path, client: httpx.Client | None = None) -> str:
        if self._cached and self._cached.is_valid():
            return self._cached.token
        signed = sign_app_jwt_openssl(self.app_id, private_key_path)
        return self.get_token(signed, client=client)


def resolve_token_from_env(
    *,
    app_id_var: str,
    install_id_var: str,
    key_path_var: str,
    pat_var: str,
    api_base: str = "https://api.github.com",
    client: httpx.Client | None = None,
) -> tuple[str | None, str]:
    """Return (token, mode) preferring renewable GitHub App credentials over static PAT."""
    app_id = os.getenv(app_id_var, "").strip()
    inst_id = os.getenv(install_id_var, "").strip()
    key_path = os.getenv(key_path_var, "").strip()
    if app_id and inst_id and key_path:
        mgr = GitHubAppTokenManager(app_id=app_id, installation_id=inst_id, api_base=api_base)
        return mgr.get_installation_token(key_path, client=client), "github_app"
    pat = os.getenv(pat_var, "").strip()
    if pat:
        return pat, "pat"
    return None, "none"
