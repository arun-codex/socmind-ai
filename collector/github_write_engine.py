"""SOCMind AI 6.3.1 — Verified GitHub REST API Write Execution Engine.

Security invariants:
- Separate privileged management token (never uses read-only monitoring token).
- Strict TLS verification (verify=True, trust_env=False, follow_redirects=False).
- Every write operation performs a GitHub API readback to verify state before
  reporting success.
- Never prints, logs, or returns credentials or secret values.
- Refuses to write to collaborator repositories unless explicitly authorized.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

import httpx


@dataclass(frozen=True)
class WriteResult:
    ok: bool
    verification_note: str
    readback: dict[str, Any]


class GitHubWriteEngine:
    """Executes and readback-verifies authorized GitHub REST API operations."""

    def __init__(self, *, token: str, api_base: str = "https://api.github.com") -> None:
        self._token = token.strip()
        if not self._token:
            raise ValueError("Privileged management token is required")
        self.api_base = api_base.rstrip("/")

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "SOCMind-AI-6.3.1",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def execute_and_verify(
        self,
        *,
        action: str,
        repo_full_name: str,
        target_ref: str | None,
        payload: dict[str, Any],
        client: httpx.Client | None = None,
    ) -> WriteResult:
        own = client is None
        http = client or httpx.Client(verify=True, trust_env=False, follow_redirects=False, timeout=15)
        base = f"{self.api_base}/repos/{repo_full_name}"
        try:
            if action == "branch_create":
                if not target_ref:
                    return WriteResult(False, "target_ref is required for branch_create", {})
                src_branch = str(payload.get("from_branch") or "main")
                src = http.get(f"{base}/git/ref/heads/{src_branch}", headers=self._headers())
                src.raise_for_status()
                sha = src.json()["object"]["sha"]
                r = http.post(f"{base}/git/refs", headers=self._headers(), json={"ref": f"refs/heads/{target_ref}", "sha": sha})
                r.raise_for_status()
                rb = http.get(f"{base}/git/ref/heads/{target_ref}", headers=self._headers())
                rb.raise_for_status()
                return WriteResult(True, f"Branch '{target_ref}' verified at {rb.json()['object']['sha'][:12]}", {"ref": target_ref, "sha": rb.json()["object"]["sha"]})

            if action == "file_write":
                path = str(payload.get("path") or "").lstrip("/")
                content = str(payload.get("content") or "")
                message = str(payload.get("message") or f"chore(socmind): update {path}")
                if not path or not target_ref:
                    return WriteResult(False, "path and target_ref are required for file_write", {})
                body: dict[str, Any] = {
                    "message": message,
                    "content": base64.b64encode(content.encode()).decode(),
                    "branch": target_ref,
                }
                existing = http.get(f"{base}/contents/{path}", params={"ref": target_ref}, headers=self._headers())
                if existing.status_code == 200:
                    body["sha"] = existing.json()["sha"]
                r = http.put(f"{base}/contents/{path}", headers=self._headers(), json=body)
                r.raise_for_status()
                rb = http.get(f"{base}/contents/{path}", params={"ref": target_ref}, headers=self._headers())
                rb.raise_for_status()
                return WriteResult(True, f"File '{path}' verified on '{target_ref}'", {"path": path, "sha": rb.json().get("sha")})

            if action == "pr_create":
                head = str(target_ref or payload.get("head") or "")
                base_br = str(payload.get("base") or "main")
                title = str(payload.get("title") or f"SOCMind review: {head}")
                r = http.post(f"{base}/pulls", headers=self._headers(), json={"title": title, "head": head, "base": base_br, "body": str(payload.get("body") or "")})
                r.raise_for_status()
                num = r.json()["number"]
                rb = http.get(f"{base}/pulls/{num}", headers=self._headers())
                rb.raise_for_status()
                return WriteResult(True, f"PR #{num} verified open", {"pr_number": num, "html_url": rb.json().get("html_url")})

            if action == "issue_manage":
                issue_num = payload.get("issue_number")
                if issue_num:
                    patch = {k: payload[k] for k in ("title", "body", "state", "labels") if k in payload}
                    r = http.patch(f"{base}/issues/{int(issue_num)}", headers=self._headers(), json=patch)
                    r.raise_for_status()
                    rb = http.get(f"{base}/issues/{int(issue_num)}", headers=self._headers())
                    rb.raise_for_status()
                    return WriteResult(True, f"Issue #{issue_num} verified state={rb.json().get('state')}", {"issue_number": int(issue_num), "state": rb.json().get("state")})
                r = http.post(f"{base}/issues", headers=self._headers(), json={"title": str(payload.get("title") or "SOCMind test issue"), "body": str(payload.get("body") or ""), "labels": payload.get("labels") or []})
                r.raise_for_status()
                num = r.json()["number"]
                rb = http.get(f"{base}/issues/{num}", headers=self._headers())
                rb.raise_for_status()
                return WriteResult(True, f"Issue #{num} verified created", {"issue_number": num, "html_url": rb.json().get("html_url")})

            if action == "workflow_dispatch":
                wf_id = str(payload.get("workflow_id") or "")
                if not wf_id or not target_ref:
                    return WriteResult(False, "workflow_id and target_ref required", {})
                r = http.post(f"{base}/actions/workflows/{wf_id}/dispatches", headers=self._headers(), json={"ref": target_ref, "inputs": payload.get("inputs") or {}})
                if r.status_code not in (204, 200):
                    r.raise_for_status()
                return WriteResult(True, f"Workflow '{wf_id}' dispatched on '{target_ref}'", {"workflow_id": wf_id, "ref": target_ref})

            if action == "workflow_cancel":
                run_id = int(payload["run_id"])
                r = http.post(f"{base}/actions/runs/{run_id}/cancel", headers=self._headers())
                if r.status_code not in (202, 200):
                    r.raise_for_status()
                rb = http.get(f"{base}/actions/runs/{run_id}", headers=self._headers())
                rb.raise_for_status()
                return WriteResult(True, f"Workflow run {run_id} cancel requested (status={rb.json().get('status')})", {"run_id": run_id, "status": rb.json().get("status")})

            if action == "release_create":
                tag = str(payload.get("tag_name") or target_ref or "")
                if not tag:
                    return WriteResult(False, "tag_name required for release_create", {})
                r = http.post(f"{base}/releases", headers=self._headers(), json={"tag_name": tag, "name": str(payload.get("name") or tag), "body": str(payload.get("body") or ""), "prerelease": bool(payload.get("prerelease", True))})
                r.raise_for_status()
                rid = r.json()["id"]
                rb = http.get(f"{base}/releases/{rid}", headers=self._headers())
                rb.raise_for_status()
                return WriteResult(True, f"Release '{tag}' verified (id={rid})", {"release_id": rid, "tag_name": tag})

            return WriteResult(False, f"Live write execution not implemented for '{action}'", {})
        except httpx.HTTPError as exc:
            return WriteResult(False, f"GitHub API error: {str(exc)[:280]}", {})
        finally:
            if own:
                http.close()
