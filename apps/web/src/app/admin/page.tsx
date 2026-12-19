"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ScrollText, ShieldAlert, Sparkles, Users } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { AdminCopilotStatus, AuditEntry, User, UserRole } from "@/lib/types";
import { formatUtcDateTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";

export default function AdminPage() {
  const { session, isOnline } = useAuth();
  const { notify } = useToast();

  const [users, setUsers] = useState<User[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [auditCursor, setAuditCursor] = useState<string | null>(null);
  const [geminiStatus, setGeminiStatus] = useState<AdminCopilotStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadAdminData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [uRes, aRes, gRes] = await Promise.all([
        api.listUsers(true, 100),
        api.listAudit(50),
        api.getAdminCopilotStatus().catch(() => null),
      ]);
      setUsers(uRes.items);
      setAudit(aRes.items);
      setAuditCursor(aRes.next_cursor);
      setGeminiStatus(gRes);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load admin resources.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAdminData();
  }, [loadAdminData]);

  if (session?.user.role !== "admin") {
    return (
      <Card className="p-6">
        <EmptyState
          icon={<ShieldAlert className="h-6 w-6 text-danger" />}
          title="403 · Administrator access required"
          description="Only an administrator can manage staff roles or review the full sanitized audit trail."
        />
      </Card>
    );
  }

  const handleUpdateUser = async (user: User, role: UserRole, active: boolean) => {
    setBusyId(user.id);
    setError(null);
    try {
      const updated = await api.updateUser(user.id, { role, active });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      notify(`Updated ${updated.handle} (${updated.role}, ${updated.active ? "active" : "disabled"})`);
      const aRes = await api.listAudit(50);
      setAudit(aRes.items);
      setAuditCursor(aRes.next_cursor);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Failed to update user.";
      setError(msg);
      notify(msg, "error");
    } finally {
      setBusyId(null);
    }
  };

  const loadMoreAudit = async () => {
    if (!auditCursor) return;
    const res = await api.listAudit(50, auditCursor);
    setAudit((prev) => [...prev, ...res.items]);
    setAuditCursor(res.next_cursor);
  };

  const userMap = Object.fromEntries(users.map((u) => [u.id, u.handle]));

  return (
    <>
      <div>
        <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
          Administration
        </h1>
        <p className="text-[0.89rem] text-muted mt-1">
          Manage staff roles, account activation, and review the append-only audit log.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-[12px] border border-[color-mix(in_srgb,var(--red)_35%,var(--border))] bg-[color-mix(in_srgb,var(--red)_8%,var(--surface))] px-4 py-3 text-[0.875rem] text-danger"
        >
          {error}
        </div>
      )}

      {geminiStatus && (
        <Card className="p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="h-5 w-5 text-primary" />
              <h2 className="text-[1.02rem] font-semibold text-ink">AI Provider Status (Sanitized)</h2>
            </div>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[0.74rem] font-semibold border ${
                geminiStatus.available_to_test
                  ? "bg-success/10 text-success border-success/30"
                  : "bg-soft text-secondary border-border"
              }`}
            >
              {geminiStatus.available_to_test
                ? "Available to test (verified_demo_only)"
                : `Offline / Local (${geminiStatus.unavailable_reason || "disabled"})`}
            </span>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-[0.82rem]">
            <div className="rounded-[9px] bg-soft border border-border p-3">
              <div className="text-muted text-[0.74rem]">Configured provider</div>
              <div className="font-semibold text-ink mt-0.5">
                {geminiStatus.ai_provider} · {geminiStatus.model_configured}
              </div>
            </div>
            <div className="rounded-[9px] bg-soft border border-border p-3">
              <div className="text-muted text-[0.74rem]">API key present</div>
              <div className="font-semibold text-ink mt-0.5">
                {geminiStatus.key_present ? "Yes (hidden)" : "No"}
              </div>
            </div>
            <div className="rounded-[9px] bg-soft border border-border p-3">
              <div className="text-muted text-[0.74rem]">Remaining allowance</div>
              <div className="font-semibold text-ink tabular-nums mt-0.5">
                {geminiStatus.allowance.run_remaining}/{geminiStatus.allowance.run_cap} run ·{" "}
                {geminiStatus.allowance.daily_remaining}/{geminiStatus.allowance.daily_cap} today
              </div>
            </div>
            <div className="rounded-[9px] bg-soft border border-border p-3">
              <div className="text-muted text-[0.74rem]">Last outcome</div>
              <div className="font-semibold text-ink mt-0.5">
                {geminiStatus.last_outcome || "No cloud calls"}
                {geminiStatus.last_latency_ms !== null ? ` · ${geminiStatus.last_latency_ms} ms` : ""}
              </div>
            </div>
          </div>
        </Card>
      )}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Users className="h-5 w-5 text-primary" />
            <CardTitle>Staff accounts ({users.length})</CardTitle>
          </div>
        </CardHeader>

        {loading ? (
          <TableSkeleton rows={3} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[0.875rem] text-secondary">
              <thead>
                <tr className="bg-soft text-[0.78rem] font-semibold text-muted border-y border-border">
                  <th className="py-2.5 pl-5 pr-3">Handle</th>
                  <th className="py-2.5 px-3">Role</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 pr-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} className="border-b border-border last:border-b-0">
                    <td className="py-3.5 pl-5 pr-3 font-semibold text-ink">{u.handle}</td>
                    <td className="py-3.5 px-3">
                      <select
                        aria-label={`Role for ${u.handle}`}
                        disabled={busyId === u.id || !isOnline}
                        value={u.role}
                        onChange={(e) =>
                          void handleUpdateUser(u, e.target.value as UserRole, u.active)
                        }
                        className="rounded-[8px] border border-border bg-surface px-2.5 py-1 text-[0.84rem] text-ink"
                      >
                        <option value="analyst">Analyst</option>
                        <option value="admin">Admin</option>
                      </select>
                    </td>
                    <td className="py-3.5 px-3">
                      <span className={u.active ? "text-success font-medium" : "text-muted"}>
                        {u.active ? "Active" : "Disabled"}
                      </span>
                    </td>
                    <td className="py-3.5 pr-5 text-right">
                      <Button
                        size="sm"
                        variant={u.active ? "danger" : "default"}
                        disabled={busyId === u.id || !isOnline}
                        onClick={() => void handleUpdateUser(u, u.role, !u.active)}
                      >
                        {u.active ? "Disable account" : "Re-enable"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ScrollText className="h-5 w-5 text-primary" />
            <CardTitle>Sanitized audit trail ({audit.length})</CardTitle>
          </div>
          <Button variant="default" size="sm" onClick={() => void loadAdminData()}>
            Refresh
          </Button>
        </CardHeader>

        {loading ? (
          <TableSkeleton rows={5} />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[0.84rem] text-secondary">
                <thead>
                  <tr className="bg-soft text-[0.76rem] font-semibold text-muted border-y border-border">
                    <th className="py-2.5 pl-5 pr-3">Time (UTC)</th>
                    <th className="py-2.5 px-3">Actor</th>
                    <th className="py-2.5 px-3">Action</th>
                    <th className="py-2.5 px-3">Target</th>
                    <th className="py-2.5 px-3">Outcome</th>
                    <th className="py-2.5 pr-5">Request ID</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((entry) => (
                    <tr key={entry.id} className="border-b border-border last:border-b-0">
                      <td className="py-3 pl-5 pr-3 tabular-nums whitespace-nowrap">
                        {formatUtcDateTime(entry.occurred_at)}
                      </td>
                      <td className="py-3 px-3 font-medium text-ink">
                        {entry.actor_id ? userMap[entry.actor_id] || entry.actor_id.slice(0, 8) : "system/worker"}
                      </td>
                      <td className="py-3 px-3 font-medium text-ink">{entry.action}</td>
                      <td className="py-3 px-3 tabular-nums">
                        {entry.target_type}:{entry.target_id.slice(0, 12)}
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={
                            entry.outcome === "success" ? "text-success font-medium" : "text-danger font-medium"
                          }
                        >
                          {titleCase(entry.outcome)}
                        </span>
                      </td>
                      <td className="py-3 pr-5 tabular-nums text-muted">
                        {entry.request_id.slice(0, 8)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {auditCursor && (
              <div className="p-4 border-t border-border flex justify-center">
                <Button variant="default" size="sm" onClick={loadMoreAudit}>
                  Load older entries
                </Button>
              </div>
            )}
          </>
        )}
      </Card>
    </>
  );
}
