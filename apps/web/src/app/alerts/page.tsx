"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  ChevronRight,
  KeyRound,
  LockKeyholeOpen,
  RotateCcw,
  ShieldCheck,
  UsersRound,
} from "lucide-react";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { ApiError, api } from "@/lib/api";
import type { Alert, AlertState, ImportJob, SeverityLevel, User } from "@/lib/types";
import { formatUtcDateTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { AlertDrawer } from "@/components/features/alert-drawer";
import { AlertStateBadge, RiskGauge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";

function AlertsContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { selectedImportId } = useAuth();
  const { dataMode } = useSocStore();

  const importId = dataMode === "live" ? "" : searchParams.get("import_id") ?? selectedImportId ?? "";
  const severity = (searchParams.get("severity") as SeverityLevel | "") || "";
  const state = (searchParams.get("state") as AlertState | "") || "";
  const ruleId = searchParams.get("rule_id") || "";
  const ownerId = searchParams.get("owner_id") || "";
  const fromTs = searchParams.get("from") || "";
  const toTs = searchParams.get("to") || "";
  const inspectId = searchParams.get("inspect") || "";

  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [imports, setImports] = useState<ImportJob[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [focusedAlert, setFocusedAlert] = useState<Alert | null>(null);

  const updateFilter = (key: string, val: string) => {
    const next = new URLSearchParams(searchParams.toString());
    if (val) next.set(key, val);
    else next.delete(key);
    next.delete("inspect");
    router.replace(`/alerts${next.toString() ? `?${next.toString()}` : ""}`);
  };

  const resetFilters = () => {
    router.replace("/alerts");
  };

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [alRes, impRes, usrRes] = await Promise.all([
        api.listAlerts({
          import_id: importId || undefined,
          data_mode: dataMode,
          severity: severity || undefined,
          state: state || undefined,
          rule_id: ruleId || undefined,
          owner_id: ownerId || undefined,
          from: fromTs || undefined,
          to: toTs || undefined,
          limit: 25,
        }),
        api.listImports(50),
        api.listUsers(false, 100),
      ]);
      setAlerts(alRes.items);
      setNextCursor(alRes.next_cursor);
      setImports(impRes.items);
      setUsers(usrRes.items);

      if (inspectId) {
        const match = alRes.items.find((a) => a.id === inspectId);
        if (match) {
          setFocusedAlert(match);
        } else {
          try {
            const single = await api.getAlert(inspectId);
            setFocusedAlert(single);
          } catch {
            // ignore missing
          }
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load alerts.");
    } finally {
      setLoading(false);
    }
  }, [importId, dataMode, severity, state, ruleId, ownerId, fromTs, toTs, inspectId]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);
  useInfraStream((event) => {
    if (event.type === "edge_intel_alert" && event.data_mode === dataMode) void loadAlerts();
  }, dataMode === "live");

  // Restore scroll position when returning to the same filtered Alerts view
  const scrollKey = `socmind:alerts:scroll:${searchParams.toString()}:${dataMode}`;
  useEffect(() => {
    if (loading) return;
    try {
      const saved = sessionStorage.getItem(scrollKey);
      if (saved) {
        const y = Number(saved);
        if (Number.isFinite(y) && y > 0) {
          requestAnimationFrame(() => window.scrollTo({ top: y, behavior: "auto" }));
        }
      }
    } catch {
      // ignore storage unavailable
    }
  }, [loading, scrollKey]);

  useEffect(() => {
    const saveScroll = () => {
      try {
        sessionStorage.setItem(scrollKey, String(Math.round(window.scrollY)));
      } catch {
        // ignore storage unavailable
      }
    };
    window.addEventListener("scroll", saveScroll, { passive: true });
    return () => {
      saveScroll();
      window.removeEventListener("scroll", saveScroll);
    };
  }, [scrollKey]);

  const handleLoadMore = async () => {
    if (!nextCursor) return;
    setLoadingMore(true);
    try {
      const res = await api.listAlerts({
        import_id: importId || undefined,
        data_mode: dataMode,
        severity: severity || undefined,
        state: state || undefined,
        rule_id: ruleId || undefined,
        owner_id: ownerId || undefined,
        from: fromTs || undefined,
        to: toTs || undefined,
        cursor: nextCursor,
        limit: 25,
      });
      setAlerts((prev) => [...prev, ...res.items]);
      setNextCursor(res.next_cursor);
    } finally {
      setLoadingMore(false);
    }
  };

  const getRuleDisplay = (a: Alert) => {
    if (a.facts.edge_intelligence) return { label: a.facts.edge_title || "Edge review", Icon: KeyRound };
    const r = a.rule_ids;
    if (r.includes("R3") && r.includes("R2")) return { label: "Multi-account login followed by success", Icon: UsersRound };
    if (r.includes("R3")) return { label: "Success after repeated failures", Icon: LockKeyholeOpen };
    if (r.includes("R2")) return { label: "Failed logins across accounts", Icon: UsersRound };
    return { label: "Repeated login failures", Icon: KeyRound };
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
            Alerts
          </h1>
          <p className="text-[0.89rem] text-muted mt-1">
            Review risk scores, inspect chronological evidence, and document decisions.
          </p>
        </div>
      </div>

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div className="flex items-center gap-2.5">
            <CardTitle>Priority queue</CardTitle>
            <span className="min-w-[24px] h-[22px] leading-[20px] rounded-[6px] text-center text-[0.76rem] px-1.5 bg-soft border border-border text-secondary font-semibold tabular-nums">
              {alerts.length}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
            <select
              aria-label="Filter by import"
              value={importId}
              onChange={(e) => updateFilter("import_id", e.target.value)}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">All imports</option>
              {imports.map((imp) => (
                <option key={imp.id} value={imp.id}>
                  Batch {imp.id.slice(0, 8)} ({imp.accepted})
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => updateFilter("severity", e.target.value)}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>

            <select
              aria-label="Filter by state"
              value={state}
              onChange={(e) => updateFilter("state", e.target.value)}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">All statuses</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="escalated">Escalated</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False positive</option>
            </select>

            <select
              aria-label="Filter by rule"
              value={ruleId}
              onChange={(e) => updateFilter("rule_id", e.target.value)}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">All rules</option>
              <option value="R1">R1 · Repeated failures</option>
              <option value="R2">R2 · Multiple accounts</option>
              <option value="R3">R3 · Success after failures</option>
            </select>

            <select
              aria-label="Filter by owner"
              value={ownerId}
              onChange={(e) => updateFilter("owner_id", e.target.value)}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">Any owner</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.handle}
                </option>
              ))}
            </select>

            <Button variant="link" size="sm" onClick={resetFilters}>
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </Button>
          </div>
        </CardHeader>

        {error && (
          <div className="px-5 pb-4 text-danger text-[0.875rem]" role="alert">
            {error}
          </div>
        )}

        {loading ? (
          <TableSkeleton rows={5} />
        ) : alerts.length === 0 ? (
          <EmptyState
            icon={<ShieldCheck className="h-6 w-6" />}
            title="No matching alerts"
            description="Adjust your severity, status, rule, or import filters to inspect other alerts."
            action={
              <Button variant="default" size="sm" onClick={resetFilters}>
                Clear filters
              </Button>
            }
          />
        ) : (
          <>
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full border-collapse text-left text-[0.875rem] text-secondary">
                <thead>
                  <tr className="bg-soft text-[0.78rem] font-semibold text-muted border-y border-border">
                    <th className="py-2.5 pl-5 pr-3">Alert</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Source IP</th>
                    <th className="py-2.5 px-3">Asset</th>
                    <th className="py-2.5 px-3">Rules</th>
                    <th className="py-2.5 px-3">Risk score</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 pr-5 w-8"></th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((a) => {
                    const { label, Icon } = getRuleDisplay(a);
                    return (
                      <tr
                        key={a.id}
                        tabIndex={0}
                        onClick={() => setFocusedAlert(a)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setFocusedAlert(a);
                          }
                        }}
                        className="border-b border-border last:border-b-0 hover:bg-pale cursor-pointer transition-colors"
                      >
                        <td className="py-3.5 pl-5 pr-3">
                          <div className="flex items-center gap-3">
                            <span className="h-9 w-9 rounded-[10px] bg-soft border border-border grid place-items-center shrink-0 text-secondary">
                              <Icon className="h-4 w-4" />
                            </span>
                            <div>
                              <div className="font-semibold text-ink">{label}</div>
                              <div className="text-[0.76rem] text-muted tabular-nums">
                                {formatUtcDateTime(a.window_start)}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3.5 px-3">
                          <SeverityBadge severity={a.severity} />
                        </td>
                        <td className="py-3.5 px-3 tabular-nums font-medium">{a.facts.edge_intelligence ? "Local observation" : a.source_ip}</td>
                        <td className="py-3.5 px-3">{titleCase(a.asset_ref)}</td>
                        <td className="py-3.5 px-3 font-medium text-ink">{a.rule_ids.join(" ")}</td>
                        <td className="py-3.5 px-3">
                          <RiskGauge risk={a.risk} severity={a.severity} />
                        </td>
                        <td className="py-3.5 px-3">
                          <AlertStateBadge state={a.state} />
                        </td>
                        <td className="py-3.5 pr-5 text-muted">
                          <ChevronRight className="h-4 w-4" />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile stacked cards */}
            <div className="md:hidden divide-y divide-border border-t border-border">
              {alerts.map((a) => {
                const { label, Icon } = getRuleDisplay(a);
                return (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => setFocusedAlert(a)}
                    className="w-full p-4 text-left hover:bg-pale transition-colors space-y-2.5"
                  >
                    <div className="flex items-start gap-3">
                      <span className="h-9 w-9 rounded-[10px] bg-soft border border-border grid place-items-center shrink-0 text-secondary">
                        <Icon className="h-4 w-4" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="font-semibold text-ink text-[0.9rem]">{label}</div>
                        <div className="text-[0.78rem] text-muted tabular-nums">
                          {a.facts.edge_intelligence ? "Local observation" : a.source_ip} · {a.facts.edge_asset_name || a.asset_ref} · {a.rule_ids.join(" ")}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <SeverityBadge severity={a.severity} />
                      <RiskGauge risk={a.risk} severity={a.severity} />
                      <AlertStateBadge state={a.state} />
                    </div>
                  </button>
                );
              })}
            </div>

            {nextCursor && (
              <div className="p-4 border-t border-border flex justify-center">
                <Button variant="default" size="sm" onClick={handleLoadMore} disabled={loadingMore}>
                  {loadingMore ? "Loading…" : "Load more alerts"}
                </Button>
              </div>
            )}
          </>
        )}
      </Card>

      <AlertDrawer
        alert={focusedAlert}
        users={users}
        onClose={() => {
          setFocusedAlert(null);
          if (inspectId) {
            const next = new URLSearchParams(searchParams.toString());
            next.delete("inspect");
            router.replace(`/alerts${next.toString() ? `?${next.toString()}` : ""}`);
          }
        }}
        onUpdated={(updated) => {
          setFocusedAlert(updated);
          setAlerts((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
        }}
        onOpenIncident={(incId) => {
          setFocusedAlert(null);
          router.push(`/incidents?inspect=${incId}`);
        }}
      />
    </>
  );
}

export default function AlertsPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={5} />}>
      <AlertsContent />
    </Suspense>
  );
}
