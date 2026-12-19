"use client";

import React, { useCallback, useEffect, useState } from "react";
import { GitBranch, RefreshCw, ShieldAlert } from "lucide-react";
import { useSocStore } from "@/store/use-soc-store";
import { api } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

interface GHRepo {
  asset_id: string;
  name: string;
  repo_full_name: string;
  status: string;
  last_seen_at: string | null;
  state: {
    default_branch: string | null;
    last_commit_sha: string | null;
    last_commit_msg: string | null;
    open_prs_count: number | null;
    last_workflow_name: string | null;
    last_workflow_conclusion: string | null;
    security_alerts_count: number | null;
    security_alerts_available: boolean;
    last_synced_at: string | null;
  } | null;
}

export default function GitHubReposPage() {
  const { dataMode } = useSocStore();
  const { session } = useAuth();
  const canSync = session?.user.role === "admin" || session?.user.role === "analyst";
  const [status, setStatus] = useState<{ token_configured: boolean; webhook_secret_configured: boolean } | null>(null);
  const [repos, setRepos] = useState<GHRepo[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sRes, rRes] = await Promise.all([api.getGitHubStatus(), api.listGitHubRepos(dataMode)]);
      setStatus(sRes);
      setRepos(rRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load GitHub status.");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSync = async (id: string) => {
    setSyncingId(id);
    setError(null);
    try {
      await api.syncGitHubRepo(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "GitHub sync failed.");
    } finally {
      setSyncingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <GitBranch className="h-5 w-5 text-primary" /> GitHub Repositories
          </h1>
          <p className="text-sm text-muted">
            Read-only GitHub monitoring (credentials stored strictly server-side).
            {status && (
              <>
                {" "}Token: <strong>{status.token_configured ? "configured" : "not configured"}</strong> · Webhook secret:{" "}
                <strong>{status.webhook_secret_configured ? "configured" : "not configured"}</strong>.
              </>
            )}
          </p>
        </div>
        <Button variant="default" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`h-4 w-4 mr-1.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-500 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {!loading && repos.length === 0 ? (
        <EmptyState
          icon={<GitBranch className="h-6 w-6" />}
          title="No GitHub repositories registered"
          description="Register a repository (owner/repo) as type github_repo via Live → Search → Integrations and set GITHUB_TOKEN on the backend to enable read-only sync."
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {repos.map((r) => (
            <Card key={r.asset_id} className="p-5 space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="font-semibold text-base">{r.name}</h2>
                  <p className="text-xs text-muted">{r.repo_full_name}</p>
                </div>
                <span className="text-xs uppercase px-2 py-0.5 rounded-full border border-border">{r.status}</span>
              </div>
              {r.state ? (
                <div className="text-xs space-y-1 text-muted">
                  <div>Branch: <strong className="text-ink">{r.state.default_branch || "N/A"}</strong> · Open PRs: <strong className="text-ink">{r.state.open_prs_count ?? "N/A"}</strong></div>
                  <div>Last commit: <code className="text-ink">{r.state.last_commit_sha || "—"}</code> {r.state.last_commit_msg || ""}</div>
                  <div>Workflow: {r.state.last_workflow_name || "None"} ({r.state.last_workflow_conclusion || "—"})</div>
                  <div>Security alerts: {r.state.security_alerts_available ? (r.state.security_alerts_count ?? 0) : "Unavailable (permission required)"}</div>
                </div>
              ) : (
                <p className="text-xs text-muted">Not synced yet.</p>
              )}
              {canSync && (
                <Button variant="default" onClick={() => void handleSync(r.asset_id)} disabled={syncingId === r.asset_id || !status?.token_configured}>
                  <RefreshCw className={`h-3.5 w-3.5 mr-1.5 ${syncingId === r.asset_id ? "animate-spin" : ""}`} />
                  {syncingId === r.asset_id ? "Syncing..." : "Sync Now"}
                </Button>
              )}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
