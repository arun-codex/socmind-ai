"use client";

import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

type MgmtStatus = Awaited<ReturnType<typeof api.ghMgmtStatus>>;
type MgmtOp = Awaited<ReturnType<typeof api.ghMgmtOperations>>["items"][number];
type AccountOverview = Awaited<ReturnType<typeof api.ghAccountOverview>>;

const ACTIONS = [
  "file_write",
  "branch_create",
  "pr_create",
  "pr_merge_review",
  "issue_manage",
  "workflow_dispatch",
  "release_create",
  "merge_main",
  "production_deploy",
  "workflow_edit",
  "branch_protection_edit",
  "collaborator_change",
  "secret_update",
  "repo_delete",
];

export function GitHubMgmtPanel() {
  const { session } = useAuth();
  const isAdmin = session?.user.role === "admin";

  const [status, setStatus] = useState<MgmtStatus | null>(null);
  const [ops, setOps] = useState<MgmtOp[]>([]);
  const [account, setAccount] = useState<AccountOverview | null>(null);
  const [accountLogin, setAccountLogin] = useState("");
  const [repoSearch, setRepoSearch] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkPreview, setBulkPreview] = useState<Awaited<ReturnType<typeof api.ghBulkPlan>> | null>(null);
  const [repo, setRepo] = useState("");
  const [action, setAction] = useState("file_write");
  const [targetRef, setTargetRef] = useState("");
  const [diffPreview, setDiffPreview] = useState("");
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [s, o, a] = await Promise.all([
        api.ghMgmtStatus(),
        api.ghMgmtOperations(),
        api.ghAccountOverview("live", repoSearch || undefined),
      ]);
      setStatus(s);
      setOps(o.items);
      setAccount(a);
    } catch (e: unknown) {
      setMsg({ kind: "err", text: e instanceof Error ? e.message : "Failed to load management status." });
    } finally {
      setLoading(false);
    }
  }, [repoSearch]);

  const discover = async () => {
    if (!accountLogin.trim()) return;
    setMsg(null);
    try {
      const r = await api.ghAccountDiscover(accountLogin.trim(), "live");
      setMsg({
        kind: "ok",
        text: `Discovered ${r.discovered} repo(s) for ${r.account_login} (new=${r.created}, updated=${r.updated}, archived=${r.archived}, forks=${r.forks}, templates=${r.templates}).`,
      });
      await load();
    } catch (e: unknown) {
      setMsg({ kind: "err", text: e instanceof Error ? e.message : "Discovery failed." });
    }
  };

  const toggleControl = async (assetId: string, patch: { excluded?: boolean; read_only?: boolean; is_production?: boolean }) => {
    setMsg(null);
    try {
      await api.ghRepoControl(assetId, patch);
      await load();
    } catch (e: unknown) {
      setMsg({ kind: "err", text: e instanceof Error ? e.message : "Failed to update repository control." });
    }
  };

  const runBulkDryRun = async () => {
    if (selectedIds.length === 0) return;
    setMsg(null);
    try {
      const res = await api.ghBulkPlan({ asset_ids: selectedIds, action, dry_run: true });
      setBulkPreview(res);
    } catch (e: unknown) {
      setMsg({ kind: "err", text: e instanceof Error ? e.message : "Bulk preview failed." });
    }
  };

  useEffect(() => {
    void load();
  }, [load]);

  const plan = async () => {
    setMsg(null);
    try {
      const r = await api.ghMgmtPlan({
        repo_full_name: repo.trim(),
        action,
        target_ref: targetRef.trim() || undefined,
        diff_preview: diffPreview.trim() || undefined,
      });
      setMsg({ kind: "ok", text: `Planned operation ${r.id.slice(0, 8)} (${r.status}${r.sensitive ? " · owner approval required" : ""}).` });
      setDiffPreview("");
      await load();
    } catch (e: unknown) {
      setMsg({ kind: "err", text: e instanceof Error ? e.message : "Failed to plan operation." });
    }
  };

  const cancel = async (id: string) => {
    setMsg(null);
    try {
      await api.ghMgmtCancel(id);
      setMsg({ kind: "ok", text: "Operation cancelled." });
      await load();
    } catch (e: unknown) {
      setMsg({ kind: "err", text: e instanceof Error ? e.message : "Cancel failed." });
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <Card className="p-3.5 flex flex-wrap items-center justify-between gap-2 border-sky-500/30 bg-sky-500/5">
        <div className="flex items-center gap-2 text-ink">
          <ShieldCheck className="h-4 w-4 text-sky-600 dark:text-sky-400 shrink-0" />
          <span>
            Default writes: <strong>{status?.default_write_branch_policy || "review/*"}</strong> · Branch protection bypass: <strong>DISABLED</strong> ·
            Mgmt token: <strong>{status?.mgmt_token_configured ? "configured" : "not configured (read-only)"}</strong> ·
            GitHub App: <strong>{status?.github_app_configured ? "configured" : "not configured"}</strong>
          </span>
        </div>
        <Button variant="default" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 mr-1 ${loading ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </Card>

      {msg && (
        <div className={`rounded-lg border px-3 py-2 ${msg.kind === "ok" ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" : "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"}`}>
          {msg.text}
        </div>
      )}

      {isAdmin && (
        <Card className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-sm text-ink">
              Account-Wide Repository Discovery ({account?.totals.total ?? 0} discovered · {account?.totals.read_only ?? 0} read-only · {account?.totals.archived ?? 0} archived · {account?.totals.excluded ?? 0} excluded)
            </div>
            <div className="flex items-center gap-2">
              <input
                value={accountLogin}
                onChange={(e) => setAccountLogin(e.target.value)}
                placeholder="GitHub account/org login"
                className="rounded border border-border bg-surface px-2.5 py-1 text-xs"
              />
              <Button variant="primary" size="sm" onClick={() => void discover()}>Discover All Repos</Button>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={repoSearch}
              onChange={(e) => setRepoSearch(e.target.value)}
              placeholder="Search repositories across account..."
              className="flex-1 min-w-[200px] rounded border border-border bg-surface px-2.5 py-1 text-xs"
            />
            <Button variant="default" size="sm" disabled={selectedIds.length === 0} onClick={() => void runBulkDryRun()}>
              Bulk Dry-Run ({selectedIds.length})
            </Button>
          </div>
          {bulkPreview && (
            <div className="rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-ink">
              <strong>Dry-Run Preview:</strong> {bulkPreview.planned_count} eligible · {bulkPreview.skipped_count} skipped (read-only/archived/excluded).
            </div>
          )}
          {(account?.repositories ?? []).length > 0 && (
            <div className="max-h-60 overflow-y-auto divide-y divide-border/60">
              {account?.repositories.map((r) => (
                <div key={r.asset_id} className="py-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label className="flex items-center gap-2 min-w-0">
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(r.asset_id)}
                      onChange={(e) =>
                        setSelectedIds((prev) => (e.target.checked ? [...prev, r.asset_id] : prev.filter((x) => x !== r.asset_id)))
                      }
                    />
                    <span className="font-medium text-ink truncate">{r.repo_full_name}</span>
                    <span className="text-[10px] text-muted">health {r.health_score}</span>
                    {r.is_archived && <span className="rounded bg-slate-500/15 px-1 text-[10px]">archived</span>}
                    {r.is_fork && <span className="rounded bg-slate-500/15 px-1 text-[10px]">fork</span>}
                    {r.is_template && <span className="rounded bg-slate-500/15 px-1 text-[10px]">template</span>}
                  </label>
                  <div className="flex items-center gap-1.5">
                    <Button variant="default" size="sm" onClick={() => void toggleControl(r.asset_id, { read_only: !r.read_only })} disabled={r.is_archived}>
                      {r.read_only ? "Read-Only" : "RW"}
                    </Button>
                    <Button variant="default" size="sm" onClick={() => void toggleControl(r.asset_id, { excluded: !r.excluded })}>
                      {r.excluded ? "Excluded" : "Active"}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {isAdmin && (
        <Card className="p-4 space-y-2.5">
          <div className="font-semibold text-sm text-ink">Plan Audited Operation (Never Bypasses Branch Protection)</div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            <input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo" className="rounded border border-border bg-surface px-2.5 py-1.5 text-xs" />
            <select value={action} onChange={(e) => setAction(e.target.value)} className="rounded border border-border bg-surface px-2 py-1.5 text-xs" aria-label="Management action">
              {ACTIONS.map((a) => (
                <option key={a} value={a}>{a}</option>
              ))}
            </select>
            <input value={targetRef} onChange={(e) => setTargetRef(e.target.value)} placeholder="branch/ref (default: review/*)" className="rounded border border-border bg-surface px-2.5 py-1.5 text-xs" />
          </div>
          <textarea
            value={diffPreview}
            onChange={(e) => setDiffPreview(e.target.value)}
            rows={2}
            placeholder="Optional proposed diff / summary (never paste secret values)"
            className="w-full rounded border border-border bg-surface px-2.5 py-1.5 text-xs"
          />
          <Button variant="primary" size="sm" onClick={() => void plan()}>Plan Operation</Button>
        </Card>
      )}

      <Card className="p-4 space-y-2">
        <div className="font-semibold text-sm text-ink">Operation Audit Log ({ops.length})</div>
        {ops.length === 0 ? (
          <p className="text-muted py-2">No management operations planned yet.</p>
        ) : (
          <div className="divide-y divide-border/60">
            {ops.map((op) => (
              <div key={op.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="font-medium text-ink">{op.action}</span>
                  <span className="ml-2 text-muted">{op.repo_full_name} {op.target_ref ? `(${op.target_ref})` : ""}</span>
                  <span className="ml-2 rounded px-1.5 py-0.5 text-[10px] border border-border uppercase">{op.status}</span>
                  {op.sensitive && <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-300">OWNER APPROVAL</span>}
                  {!op.reversible && <span className="ml-1.5 rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-700 dark:text-rose-300">IRREVERSIBLE</span>}
                  <div className="text-[11px] text-muted">{op.expected_impact}</div>
                </div>
                {isAdmin && (op.status === "planned" || op.status === "awaiting_approval") && (
                  <Button variant="default" size="sm" onClick={() => void cancel(op.id)}>
                    <XCircle className="h-3.5 w-3.5 mr-1" /> Cancel
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
