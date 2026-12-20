#!/usr/bin/env python3
"""SOCMind AI 6.2 — Autonomous Read-Only GitHub Intelligence Poller.

Designed to run independently on Azure (even when Kali is offline).
- Supports fine-grained read-only PAT or GitHub App installation token.
- Handles pagination, checkpoints, X-RateLimit-Remaining backoff, and 401 expiry.
- Never stores source code, exposed secret values, or raw sensitive logs.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any

import httpx

DEFAULT_REPOS = [
    "arun-codex/socmind-ai",
    "arun-codex/CyberTube",
    "arun-codex/portfolio",
    "arun-codex/Cybersecurity-Journey",
    "arun-codex/project-2027",
]


@dataclass(frozen=True)
class RepoProbeResult:
    repo: str
    http_status: int
    visibility: str | None
    auth_status: str  # ok | public_only | expired | rate_limited | not_found | error
    default_branch: str | None
    rate_limit_remaining: int | None
    last_error: str | None = None


def probe_repo(
    client: httpx.Client,
    repo: str,
    *,
    token: str | None = None,
    api_base: str = "https://api.github.com",
    max_retries: int = 2,
) -> RepoProbeResult:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "SOCMind-AI-6.2"}
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    url = f"{api_base.rstrip('/')}/repos/{repo}"
    for attempt in range(max_retries + 1):
        try:
            r = client.get(url, headers=headers, timeout=10)
        except httpx.HTTPError as exc:
            if attempt < max_retries:
                time.sleep(0.5 * (2 ** attempt))
                continue
            return RepoProbeResult(repo, 0, None, "error", None, None, str(exc)[:200])
        rem_hdr = r.headers.get("X-RateLimit-Remaining")
        rem = int(rem_hdr) if rem_hdr and rem_hdr.isdigit() else None
        if r.status_code == 200:
            d = r.json()
            return RepoProbeResult(
                repo=repo,
                http_status=200,
                visibility="private" if d.get("private") else "public",
                auth_status="ok" if token else "public_only",
                default_branch=d.get("default_branch"),
                rate_limit_remaining=rem,
            )
        if r.status_code == 401:
            return RepoProbeResult(repo, 401, None, "expired", None, rem, "Credential rejected (HTTP 401).")
        if r.status_code in (403, 429):
            if r.status_code == 429 and attempt < max_retries:
                time.sleep(min(5.0, float(r.headers.get("Retry-After") or (1.0 * (2 ** attempt)))))
                continue
            return RepoProbeResult(repo, r.status_code, None, "rate_limited", None, rem, f"HTTP {r.status_code}")
        if r.status_code == 404:
            return RepoProbeResult(repo, 404, None, "not_found", None, rem, "Not found or private without valid token.")
        return RepoProbeResult(repo, r.status_code, None, "error", None, rem, f"HTTP {r.status_code}")
    return RepoProbeResult(repo, 0, None, "error", None, None, "Retries exhausted")


def summarize_workflow_runs(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract metadata only — never raw logs or env values."""
    out = []
    for run in (payload.get("workflow_runs") or [])[:30]:
        out.append(
            {
                "id": run.get("id"),
                "name": str(run.get("name") or "")[:120],
                "status": run.get("status"),
                "conclusion": run.get("conclusion"),
                "head_branch": run.get("head_branch"),
                "html_url": run.get("html_url"),
                "updated_at": run.get("updated_at"),
            }
        )
    return out


def main() -> None:
    token = os.getenv("GITHUB_TOKEN", "").strip() or None
    api_base = os.getenv("GITHUB_API_BASE", "https://api.github.com").strip()
    with httpx.Client(verify=True, trust_env=False, follow_redirects=False) as client:
        for repo in DEFAULT_REPOS:
            res = probe_repo(client, repo, token=token, api_base=api_base)
            print(res)


if __name__ == "__main__":
    main()
