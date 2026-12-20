"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Download, GitBranch, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { useSocStore } from "@/store/use-soc-store";
import { api } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { GitHubMgmtPanel } from "@/components/features/github-mgmt-panel";

type GHTab = "overview" | "repos" | "logs" | "actions" | "security" | "prs" | "audit" | "deployments" | "management";
type OverviewData = Awaited<ReturnType<typeof api.ghIntelOverview>>;
type CapData = Awaited<ReturnType<typeof api.ghIntelCapabilities>>;
type EventItem = Awaited<ReturnType<typeof api.ghIntelEvents>>["items"][number];
type AlertItem = Awaited<ReturnType<typeof api.ghIntelAlerts>>["items"][number];

const TABS: Array<[GHTab, string]> = [
  ["overview", "Overview"],
  ["repos", "Repositories"],
  ["logs", "Live Activity Logs"],
  ["actions", "GitHub Actions"],
  ["security", "Security Alerts"],
  ["prs", "Pull Requests"],
  ["audit", "Access and Audit"],
  ["deployments", "Deployments"],
  ["management", "Management"],
];

export default function GitHubReposPage() {
  const { dataMode } = useSocStore();
  const { session } = useAuth();
  const isAdmin = session?.user.role === "admin";
  const canSync = isAdmin || session?.user.role === "analyst";

  const [tab, setTab] = useState<GHTab>("overview");
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [caps, setCaps] = useState<CapData | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [repoFilter, setRepoFilter] = useState("");
  const [sevFilter, setSevFilter] = useState("");
  const [search, setSearch] = useState("");
  const [newRepo, setNewRepo] = useState("");
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, cp, ev, al] = await Promise.all([
        api.ghIntelOverview(dataMode),
        api.ghIntelCapabilities(),
        api.ghIntelEvents({ data_mode: dataMode }),
        api.ghIntelAlerts({ data_mode: dataMode }),
      ]);
      setOverview(ov);
      setCaps(cp);
      setEvents(ev.items);
      setAlerts(al.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load GitHub intelligence.");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const filteredEvents = useMemo(() => {
    return events.filter((e) => {
      if (repoFilter && e.repo_full_name !== repoFilter) return false;
      if (sevFilter && e.severity !== sevFilter) return false;
      if (search && !e.summary.toLowerCase().includes(search.toLowerCase()) && !e.event_type.toLowerCase().includes(search.toLowerCase())) return false;
      if (tab === "actions") return e.category === "actions";
      if (tab === "prs") return e.category === "pull_requests";
      if (tab === "audit") return e.category === "audit";
      if (tab === "deployments") return e.category === "deployments";
      return true;
    });
  }, [events, repoFilter, sevFilter, search, tab]);

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (repoFilter && a.repo_full_name !== repoFilter) return false;
      if (sevFilter && a.severity !== sevFilter) return false;
      if (search && !a.title.toLowerCase().includes(search.toLowerCase())) return false;
      return true;
    });
  }, [alerts, repoFilter, sevFilter, search]);

  const exportCsv = () => {
    const header = "occurred_at,repo,category,event_type,kind,severity,actor,summary\n";
    const rows = filteredEvents.map((e) =>
      [e.occurred_at, e.repo_full_name, e.category, e.event_type, e.kind, e.severity, e.actor_login || "", `"${e.summary.replace(/"/g, '""')}"`].join(",")
    );
    const blob = new Blob([header + rows.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `socmind-github-events-${dataMode}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const enroll = async () => {
    if (!newRepo.trim()) return;
    setError(null);
    setMessage(null);
    try {
      await api.ghIntelEnrollRepo({ repo_full_name: newRepo.trim(), data_mode: dataMode });
      setMessage(`Enrolled ${newRepo.trim()}.`);
      setNewRepo("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to enroll repository.");
    }
  };

  const checkRepo = async (assetId: string) => {
    setError(null);
    setMessage(null);
    try {
      const r = await api.ghIntelCheckRepo(assetId);
      setMessage(`${r.repo_full_name}: status=${r.auth_status}${r.visibility ? `, visibility=${r.visibility}` : ""}${r.rate_limit_remaining != null ? `, rate_remaining=${r.rate_limit_remaining}` : ""}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Connection check failed.");
    }
  };

  const removeRepo = async (assetId: string, name: string) => {
    setError(null);
    setMessage(null);
    try {
      await api.ghIntelRemoveRepo(assetId);
      setMessage(`Removed ${name}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove repository.");
    }
  };

  const sevBadge = (sev: string) => {
    if (sev === "critical" || sev === "high") return "bg-rose-500/15 text-rose-700 dark:text-rose-300";
    if (sev === "medium") return "bg-amber-500/15 text-amber-700 dark:text-amber-300";
    return "bg-slate-500/15 text-muted";
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <GitBranch className="h-5 w-5 text-primary" /> GitHub Security Intelligence
          </h1>
          <p className="text-xs text-muted">
            Read-only multi-repository monitoring · Auth token:{" "}
            <strong>{overview?.token_configured ? "configured" : "not configured"}</strong> · Webhook secret:{" "}
            <strong>{overview?.webhook_secret_configured ? "configured" : "not configured"}</strong> · Secrets never stored.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="default" size="sm" onClick={exportCsv} disabled={filteredEvents.length === 0}>
            <Download className="h-3.5 w-3.5 mr-1.5" /> CSV
          </Button>
          <Button variant="default" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 mr-1.5 ${loading ? "animate-spin" : ""}`} /> Refresh
          </Button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
        <Card className="p-3"><div className="text-muted">Enrolled Repos</div><div className="text-lg font-bold text-ink">{overview?.kpis.total_repos ?? 0}</div></Card>
        <Card className="p-3"><div className="text-muted">Open Security Alerts</div><div className="text-lg font-bold text-ink">{overview?.kpis.open_security_alerts ?? 0}</div></Card>
        <Card className="p-3"><div className="text-muted">Critical Alerts</div><div className="text-lg font-bold text-rose-600 dark:text-rose-400">{overview?.kpis.critical_alerts ?? 0}</div></Card>
        <Card className="p-3"><div className="text-muted">High Alerts</div><div className="text-lg font-bold text-amber-600 dark:text-amber-400">{overview?.kpis.high_alerts ?? 0}</div></Card>
        <Card className="p-3"><div className="text-muted">Failed Workflows (7d)</div><div className="text-lg font-bold text-ink">{overview?.kpis.failed_workflows_7d ?? 0}</div></Card>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-border pb-2" role="tablist" aria-label="GitHub intelligence sections">
        {TABS.map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === key ? "bg-primary text-white" : "text-muted hover:bg-surface-hover hover:text-ink"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}
      {message && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
          {message}
        </div>
      )}

      {/* Overview Tab */}
      {tab === "overview" && (
        <Card className="p-4 text-xs space-y-2.5">
          <div className="font-semibold text-sm text-ink">Honest Source &amp; Permission Capability Matrix</div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {(caps?.capabilities ?? []).map((c) => (
              <div key={c.source} className="rounded-lg border border-border p-2.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-ink">{c.label}</span>
                  <span className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${c.github_app ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-amber-500/15 text-amber-700 dark:text-amber-300"}`}>
                    {c.public ? "Public + Auth" : c.github_app ? "Auth Required" : "Unavailable"}
                  </span>
                </div>
                <p className="text-[11px] text-muted">{c.note}</p>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Repositories Tab */}
      {tab === "repos" && (
        <div className="space-y-3 text-xs">
          {isAdmin && (
            <Card className="p-3.5 flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={newRepo}
                onChange={(e) => setNewRepo(e.target.value)}
                placeholder="owner/repository (e.g. arun-codex/socmind-ai)"
                className="flex-1 min-w-[220px] rounded border border-border bg-surface px-2.5 py-1.5 text-xs"
              />
              <Button variant="primary" size="sm" onClick={() => void enroll()}>
                <Plus className="h-3.5 w-3.5 mr-1" /> Enroll Repo
              </Button>
            </Card>
          )}
          {(overview?.repos ?? []).length === 0 ? (
            <EmptyState
              icon={<GitBranch className="h-6 w-6" />}
              title="No repositories enrolled"
              description="Enroll authorized owner/repo names above to monitor commits, Actions, PRs, deployments, and security alert metadata."
            />
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
              {overview?.repos.map((r) => (
                <Card key={r.asset_id} className="p-4 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-semibold text-sm text-ink truncate">{r.repo_full_name}</div>
                      <div className="text-[11px] text-muted">
                        {r.visibility || "visibility unknown"} · auth: <strong>{r.auth_status}</strong>
                        {r.rate_limit_remaining != null ? ` · rate left: ${r.rate_limit_remaining}` : ""}
                      </div>
                    </div>
                    <span className="rounded px-1.5 py-0.5 text-[10px] border border-border uppercase">{r.default_branch || "—"}</span>
                  </div>
                  {r.last_error && <div className="text-[11px] text-amber-600 dark:text-amber-400">{r.last_error}</div>}
                  <div className="text-[11px] text-muted">
                    Open alerts: <strong className="text-ink">{r.security_alerts_open}</strong> · PRs:{" "}
                    <strong className="text-ink">{r.open_prs_count ?? "N/A"}</strong> · Last sync:{" "}
                    {r.last_synced_at ? new Date(r.last_synced_at).toLocaleString() : "Never"}
                  </div>
                  {canSync && (
                    <div className="flex items-center gap-2">
                      <Button variant="default" size="sm" onClick={() => void checkRepo(r.asset_id)}>Test Connection</Button>
                      {isAdmin && (
                        <Button variant="default" size="sm" onClick={() => void removeRepo(r.asset_id, r.repo_full_name)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </div>
                  )}
                </Card>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Management Tab */}
      {tab === "management" && <GitHubMgmtPanel />}

      {/* Filter Bar for Event & Alert Tabs */}
      {tab !== "overview" && tab !== "repos" && tab !== "management" && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            aria-label="Filter by repository"
            value={repoFilter}
            onChange={(e) => setRepoFilter(e.target.value)}
            className="rounded border border-border bg-surface px-2 py-1.5 text-xs"
          >
            <option value="">All repositories</option>
            {(overview?.repos ?? []).map((r) => (
              <option key={r.asset_id} value={r.repo_full_name}>{r.repo_full_name}</option>
            ))}
          </select>
          <select
            aria-label="Filter by severity"
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="rounded border border-border bg-surface px-2 py-1.5 text-xs"
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search events or alerts..."
            className="flex-1 min-w-[180px] rounded border border-border bg-surface px-2.5 py-1.5 text-xs"
          />
        </div>
      )}

      {/* Security Alerts Tab */}
      {tab === "security" && (
        <Card className="p-4 text-xs space-y-2">
          <div className="font-semibold text-sm text-ink">Dependabot, Code Scanning &amp; Secret Scanning Metadata ({filteredAlerts.length})</div>
          {filteredAlerts.length === 0 ? (
            <p className="text-muted py-3">No security alerts recorded for the selected filters. Raw secret values are never stored.</p>
          ) : (
            <div className="divide-y divide-border/60">
              {filteredAlerts.map((a) => (
                <div key={a.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-medium text-ink">{a.title}</span>
                    <span className="ml-2 text-muted">{a.repo_full_name} · {a.alert_source}</span>
                    {a.source_url && (
                      <a href={a.source_url} target="_blank" rel="noreferrer" className="ml-2 text-primary underline">View</a>
                    )}
                  </div>
                  <span className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${sevBadge(a.severity)}`}>{a.severity} · {a.state}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* Activity / Actions / PRs / Audit / Deployments Tabs */}
      {(tab === "logs" || tab === "actions" || tab === "prs" || tab === "audit" || tab === "deployments") && (
        <Card className="p-4 text-xs space-y-2">
          <div className="font-semibold text-sm text-ink">{TABS.find((t) => t[0] === tab)?.[1]} ({filteredEvents.length})</div>
          {filteredEvents.length === 0 ? (
            <p className="text-muted py-3">No events recorded yet for this view.</p>
          ) : (
            <div className="divide-y divide-border/60">
              {filteredEvents.map((e) => (
                <div key={e.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="font-medium text-ink">{e.summary}</span>
                    <div className="text-[11px] text-muted">
                      {e.repo_full_name} · {e.event_type} · {e.kind} · {new Date(e.occurred_at).toLocaleString()}
                      {e.source_url && (
                        <> · <a href={e.source_url} target="_blank" rel="noreferrer" className="text-primary underline">Source</a></>
                      )}
                    </div>
                  </div>
                  <span className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${sevBadge(e.severity)}`}>{e.severity}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
