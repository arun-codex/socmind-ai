"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ScrollText, ShieldAlert } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { AuditEntry } from "@/lib/types";
import { formatUtcDateTime } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { useToast } from "@/components/ui/toast";

export default function AdminAuditLogsPage() {
  const { session } = useAuth();
  const { notify } = useToast();
  const [items, setItems] = useState<AuditEntry[]>([]);
  const [prefix, setPrefix] = useState("auth.");
  const [outcome, setOutcome] = useState<"" | "success" | "failure">("");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getAdminAuditLogs({
        action_prefix: prefix || undefined,
        outcome: outcome || undefined,
        limit: 100,
      });
      setItems(res.items);
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to load audit logs.", "error");
    } finally {
      setLoading(false);
    }
  }, [prefix, outcome, notify]);

  useEffect(() => {
    if (session?.user.role === "admin") {
      void load();
    }
  }, [session, load]);

  if (session?.user.role !== "admin") {
    return (
      <Card className="p-6">
        <EmptyState
          icon={<ShieldAlert className="h-6 w-6 text-danger" />}
          title="403 · Administrator access required"
          description="Only an administrator can view authentication and security audit logs."
        />
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-[1.6rem] font-semibold tracking-[-0.04em] text-ink">
          Authentication Audit Logs
        </h1>
        <p className="text-xs text-muted mt-1">
          Append-only record of sign-ins, failed attempts, password changes, MFA events, and admin actions.
        </p>
      </div>

      <Card className="p-4 space-y-4">
        <div className="flex flex-wrap gap-2">
          <select
            value={prefix}
            onChange={(e) => setPrefix(e.target.value)}
            className="rounded-[9px] border border-border bg-surface px-3 py-1.5 text-xs text-ink"
          >
            <option value="auth.">Authentication (auth.*)</option>
            <option value="session.">Legacy sessions (session.*)</option>
            <option value="admin.">Admin actions (admin.*)</option>
            <option value="user.">User updates (user.*)</option>
            <option value="">All audit events</option>
          </select>
          <select
            value={outcome}
            onChange={(e) => setOutcome(e.target.value as "" | "success" | "failure")}
            className="rounded-[9px] border border-border bg-surface px-3 py-1.5 text-xs text-ink"
          >
            <option value="">All outcomes</option>
            <option value="success">Success</option>
            <option value="failure">Failure</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border text-muted">
              <tr>
                <th className="py-2 pr-3 font-medium">Timestamp (UTC)</th>
                <th className="py-2 pr-3 font-medium">Event</th>
                <th className="py-2 pr-3 font-medium">Outcome</th>
                <th className="py-2 pr-3 font-medium">Target</th>
                <th className="py-2 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-muted">
                    Loading audit logs…
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-muted">
                    <ScrollText className="h-5 w-5 mx-auto mb-1 opacity-50" />
                    No audit entries match the current filter.
                  </td>
                </tr>
              ) : (
                items.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2 pr-3 font-mono text-[11px] text-muted whitespace-nowrap">
                      {formatUtcDateTime(r.occurred_at)}
                    </td>
                    <td className="py-2 pr-3 font-mono text-ink">{r.action}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          r.outcome === "success"
                            ? "bg-emerald-500/15 text-emerald-500"
                            : "bg-danger/15 text-danger"
                        }`}
                      >
                        {r.outcome}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-muted">{r.target_id}</td>
                    <td className="py-2 font-mono text-[10px] text-muted max-w-[320px] truncate">
                      {JSON.stringify(r.change_summary || {})}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
