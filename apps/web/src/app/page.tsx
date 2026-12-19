"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  ChevronRight,
  FolderKanban,
  KeyRound,
  LockKeyholeOpen,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  Upload,
  UsersRound,
} from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { Alert, ImportJob, Incident, OverviewMetrics, SeverityLevel, User } from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { ActivityChart } from "@/components/charts/activity-chart";
import { SeverityDonut } from "@/components/charts/severity-donut";
import { AlertDrawer } from "@/components/features/alert-drawer";
import { ImportDialog } from "@/components/features/import-dialog";
import { AnimatedCounter } from "@/components/ui/animated-counter";
import { AlertStateBadge, RiskGauge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton, TableSkeleton } from "@/components/ui/skeleton";

export default function OverviewPage() {
  const router = useRouter();
  const { selectedImportId, setSelectedImportId, isOnline } = useAuth();
  const { dataMode, openCopilot } = useSocStore();

  const [imports, setImports] = useState<ImportJob[]>([]);
  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [focusedAlert, setFocusedAlert] = useState<Alert | null>(null);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<Date | null>(null);
  const reqIdRef = React.useRef(0);

  useEffect(() => {
    setFocusedAlert(null);
    if (dataMode === "live" && selectedImportId) {
      setSelectedImportId("");
    }
  }, [dataMode, selectedImportId, setSelectedImportId]);

  const loadDashboard = useCallback(async () => {
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const scopeImport = dataMode === "demo" ? selectedImportId || undefined : undefined;
      const [impRes, ovRes, alRes, incRes, usrRes] = await Promise.all([
        api.listImports(50),
        api.getOverview({ import_id: scopeImport, data_mode: dataMode }),
        api.listAlerts({ import_id: scopeImport, data_mode: dataMode, limit: 25 }),
        api.listIncidents({ data_mode: dataMode, limit: 50 }),
        api.listUsers(false, 100),
      ]);
      if (reqId !== reqIdRef.current) return; // ignore stale response from prior mode/filter
      setImports(impRes.items);
      setMetrics(ovRes);
      setAlerts(alRes.items);
      setIncidents(incRes.items);
      setUsers(usrRes.items);
      setLastRefreshedAt(new Date());
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(err instanceof ApiError ? err.message : "Failed to load security overview.");
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, [selectedImportId, dataMode]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const totalEvents = metrics ? metrics.timeline.reduce((sum, b) => sum + b.total, 0) : 0;
  const openAlerts = alerts.filter((a) => ["new", "investigating", "escalated"].includes(a.state));
  const openAlertsCount = metrics?.open_alerts ?? openAlerts.length;
  const criticalOpen = metrics?.open_critical ?? openAlerts.filter((a) => a.severity === "critical").length;
  const closedIncidents = metrics?.closed_incidents ?? incidents.filter((i) => i.state === "closed").length;
  const topOpenAlert = metrics?.top_open_alert !== undefined ? metrics.top_open_alert : (openAlerts[0] ?? null);
  const totalGroups = alerts[0]?.facts.batch_group_count;

  const getRuleDisplay = (a: Alert) => {
    const r = a.rule_ids;
    if (r.includes("R3") && r.includes("R2")) return { label: "Multi-account login followed by success", Icon: UsersRound };
    if (r.includes("R3")) return { label: "Success after repeated failures", Icon: LockKeyholeOpen };
    if (r.includes("R2")) return { label: "Failed logins across accounts", Icon: UsersRound };
    return { label: "Repeated login failures", Icon: KeyRound };
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-[1.6rem] sm:text-[1.9rem] font-semibold tracking-[-0.04em] text-ink leading-tight">
              Security overview
            </h1>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[0.74rem] font-semibold border ${
                dataMode === "demo"
                  ? "bg-amber/10 text-amber border-amber/30"
                  : "bg-success/10 text-success border-success/30"
              }`}
            >
              <span className="h-1.5 w-1.5 rounded-full bg-current" />
              {dataMode === "demo" ? "Demo Mode (Synthetic)" : "Live Mode (Authorized)"}
            </span>
          </div>
          <p className="text-[0.875rem] text-muted mt-1">
            {selectedImportId
              ? `Scoped to import ${selectedImportId.slice(0, 8)}`
              : `Authentication telemetry, prioritized alerts, and active triage (${dataMode} mode)`}
            {lastRefreshedAt ? ` · Refreshed ${lastRefreshedAt.toISOString().slice(11, 19)} UTC` : ""}
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap w-full sm:w-auto">
          {dataMode === "demo" && (
            <select
              aria-label="Filter dashboard by import batch"
              value={selectedImportId}
              onChange={(e) => setSelectedImportId(e.target.value)}
              className="min-h-[38px] rounded-[9px] border border-border bg-surface px-3 text-[0.84rem] font-medium text-secondary shadow-card flex-1 sm:flex-none"
            >
              <option value="">All demo imports & streams ({imports.length})</option>
              {imports.map((imp) => (
                <option key={imp.id} value={imp.id}>
                  Batch {imp.id.slice(0, 8)} · {imp.accepted} events ({imp.state})
                </option>
              ))}
            </select>
          )}

          <Button
            variant="default"
            size="sm"
            onClick={() =>
              openCopilot({
                type: "dashboard",
                label: `${titleCase(dataMode)} Overview`,
                initialPrompt: "Summarize the current alerts and what I should investigate first.",
              })
            }
          >
            <Sparkles className="h-4 w-4 text-primary" />
            Ask Copilot
          </Button>

          <Button
            variant="primary"
            size="sm"
            onClick={() => setImportModalOpen(true)}
            disabled={!isOnline}
          >
            <Upload className="h-4 w-4" />
            Import logs
          </Button>
        </div>
      </div>

      {error && (
        <Card className="p-4 border-danger/40 text-danger text-[0.9rem]" role="alert">
          {error}
        </Card>
      )}

      {!loading && totalEvents === 0 && alerts.length === 0 ? (
        <Card className="p-6">
          <EmptyState
            icon={<Upload className="h-6 w-6" />}
            title={
              dataMode === "demo"
                ? "No demo events loaded yet"
                : "No live events ingested yet"
            }
            description={
              dataMode === "demo"
                ? "Import the 43-event demo.csv fixture or launch the Demo Simulator to generate synthetic alerts."
                : "Configure an authorized log source in Log Sources and send events via the authenticated ingestion API."
            }
            action={
              dataMode === "demo" ? (
                <>
                  <Button variant="primary" onClick={() => setImportModalOpen(true)} disabled={!isOnline}>
                    <Upload className="h-4 w-4" />
                    Import demo.csv
                  </Button>
                  <Button variant="default" onClick={() => router.push("/demo")}>
                    <Play className="h-4 w-4" />
                    Open Demo Simulator
                  </Button>
                </>
              ) : (
                <Button variant="primary" onClick={() => router.push("/sources")}>
                  Configure Log Sources
                </Button>
              )
            }
          />
        </Card>
      ) : (
        <>
          {/* KPI Cards with Animated Counters */}
          <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
            {loading ? (
              Array.from({ length: 4 }).map((_, i) => (
                <Card key={i} className="p-5 space-y-3">
                  <Skeleton className="h-4 w-24" />
                  <Skeleton className="h-8 w-16" />
                </Card>
              ))
            ) : (
              <>
                <Link
                  href="/events"
                  className="bg-surface border border-border rounded-[14px] shadow-card p-4 sm:p-5 flex flex-col justify-between gap-3 hover:border-primary/45 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[0.85rem] font-medium text-secondary">Events analyzed</span>
                    <span className="h-8 w-8 rounded-[9px] grid place-items-center bg-tint text-primary shrink-0">
                      <Activity className="h-4 w-4" />
                    </span>
                  </div>
                  <div className="flex items-baseline gap-2.5">
                    <strong className="text-[1.85rem] font-semibold tracking-[-0.04em] text-ink leading-none">
                      <AnimatedCounter value={totalEvents} />
                    </strong>
                    <small className="text-[0.77rem] text-muted">
                      {totalGroups ? `${totalGroups} groups` : `${imports.length} batch(es)`}
                    </small>
                  </div>
                </Link>

                <Link
                  href="/alerts?state=new,investigating,escalated"
                  className="bg-surface border border-border rounded-[14px] shadow-card p-4 sm:p-5 flex flex-col justify-between gap-3 hover:border-primary/45 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[0.85rem] font-medium text-secondary">Open alerts</span>
                    <span className="h-8 w-8 rounded-[9px] grid place-items-center bg-purple-500/10 text-purple-500 shrink-0">
                      <ShieldAlert className="h-4 w-4" />
                    </span>
                  </div>
                  <div className="flex items-baseline gap-2.5">
                    <strong className="text-[1.85rem] font-semibold tracking-[-0.04em] text-ink leading-none">
                      <AnimatedCounter value={openAlertsCount} />
                    </strong>
                    <small className="text-[0.77rem] text-muted">
                      {metrics?.total_alerts ?? alerts.length} total
                    </small>
                  </div>
                </Link>

                <Link
                  href="/alerts?severity=high,critical&state=new,investigating,escalated"
                  className="bg-surface border border-border rounded-[14px] shadow-card p-4 sm:p-5 flex flex-col justify-between gap-3 hover:border-primary/45 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[0.85rem] font-medium text-secondary">High & critical</span>
                    <span className="h-8 w-8 rounded-[9px] grid place-items-center bg-danger/10 text-danger shrink-0">
                      <TriangleAlert className="h-4 w-4" />
                    </span>
                  </div>
                  <div className="flex items-baseline gap-2.5">
                    <strong className="text-[1.85rem] font-semibold tracking-[-0.04em] text-ink leading-none">
                      <AnimatedCounter value={metrics?.open_high_critical ?? 0} />
                    </strong>
                    <small className="text-[0.77rem] text-muted">{criticalOpen} critical</small>
                  </div>
                </Link>

                <Link
                  href="/incidents"
                  className="bg-surface border border-border rounded-[14px] shadow-card p-4 sm:p-5 flex flex-col justify-between gap-3 hover:border-primary/45 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[0.85rem] font-medium text-secondary">Active incidents</span>
                    <span className="h-8 w-8 rounded-[9px] grid place-items-center bg-success/10 text-success shrink-0">
                      <FolderKanban className="h-4 w-4" />
                    </span>
                  </div>
                  <div className="flex items-baseline gap-2.5">
                    <strong className="text-[1.85rem] font-semibold tracking-[-0.04em] text-ink leading-none">
                      <AnimatedCounter value={metrics?.open_incidents ?? 0} />
                    </strong>
                    <small className="text-[0.77rem] text-muted">{closedIncidents} closed</small>
                  </div>
                </Link>
              </>
            )}
          </div>

          {/* Highest-Priority Open Alert Shortcut */}
          {!loading && topOpenAlert && (
            <Card className="px-4 py-3.5 sm:px-5 flex flex-wrap items-center justify-between gap-3 border-primary/25 bg-pale/55">
              <div className="flex items-center gap-3 min-w-0">
                <RiskGauge risk={topOpenAlert.risk} severity={topOpenAlert.severity} />
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-[0.74rem] font-semibold uppercase tracking-wide text-primary">
                      Highest-priority open alert
                    </span>
                    <SeverityBadge severity={topOpenAlert.severity} />
                    <AlertStateBadge state={topOpenAlert.state} />
                  </div>
                  <div className="text-[0.9rem] font-semibold text-ink truncate mt-0.5">
                    {titleCase(topOpenAlert.asset_ref)} · {topOpenAlert.rule_ids.join(" · ")} ·{" "}
                    <span className="text-muted font-medium tabular-nums">{topOpenAlert.source_ip}</span>
                  </div>
                </div>
              </div>
              <Link href={`/investigation?alert=${encodeURIComponent(topOpenAlert.id)}`}>
                <Button variant="primary" size="sm">
                  Investigate top alert
                  <ChevronRight className="h-4 w-4" />
                </Button>
              </Link>
            </Card>
          )}

          {/* Interactive Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-[1.72fr_1fr] gap-5">
            <ActivityChart
              timeline={metrics?.timeline || []}
              onSelectWindow={(fromIso, toIso) =>
                router.push(`/alerts?from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}`)
              }
            />
            <SeverityDonut
              totalAlerts={metrics?.total_alerts ?? 0}
              bySeverity={metrics?.by_severity || {}}
              onSelectSeverity={(sev: SeverityLevel) => router.push(`/alerts?severity=${sev}`)}
              onShowRulesInfo={() => router.push("/rules")}
            />
          </div>

          {/* Priority Queue Table */}
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2.5">
                <CardTitle>Priority queue</CardTitle>
                <span className="min-w-[24px] h-[22px] leading-[20px] rounded-[6px] text-center text-[0.76rem] px-1.5 bg-soft border border-border text-secondary font-semibold tabular-nums">
                  {alerts.length}
                </span>
              </div>
              <Link
                href={selectedImportId ? `/alerts?import_id=${selectedImportId}` : "/alerts"}
                className="text-[0.85rem] font-semibold text-primary hover:underline"
              >
                View all
              </Link>
            </CardHeader>

            {loading ? (
              <TableSkeleton rows={4} />
            ) : alerts.length === 0 ? (
              <EmptyState
                icon={<ShieldCheck className="h-6 w-6" />}
                title="No alerts in this scope"
                description="All analyzed windows were below detection thresholds, or switch the mode/import filter above."
              />
            ) : (
              <>
                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full border-collapse text-left text-[0.875rem] text-secondary">
                    <thead>
                      <tr className="bg-soft text-[0.77rem] font-semibold text-muted border-y border-border">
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
                      {alerts.slice(0, 6).map((a) => {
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
                                    {formatUtcTime(a.window_start)} UTC · {a.facts.total_events ?? "?"} events
                                  </div>
                                </div>
                              </div>
                            </td>
                            <td className="py-3.5 px-3">
                              <SeverityBadge severity={a.severity} />
                            </td>
                            <td className="py-3.5 px-3 tabular-nums font-medium">{a.source_ip}</td>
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

                <div className="md:hidden divide-y divide-border border-t border-border">
                  {alerts.slice(0, 6).map((a) => {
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
                            <div className="font-semibold text-ink text-[0.9rem] leading-snug">{label}</div>
                            <div className="text-[0.78rem] text-muted tabular-nums mt-0.5">
                              {a.source_ip} · {a.asset_ref} · {formatUtcTime(a.window_start)} UTC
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
              </>
            )}
          </Card>
        </>
      )}

      <AlertDrawer
        alert={focusedAlert}
        users={users}
        onClose={() => setFocusedAlert(null)}
        onUpdated={(updated) => {
          setFocusedAlert(updated);
          setAlerts((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
          void loadDashboard();
        }}
        onOpenIncident={(incId) => {
          setFocusedAlert(null);
          router.push(`/incidents?inspect=${incId}`);
        }}
      />

      <ImportDialog
        open={importModalOpen}
        onClose={() => setImportModalOpen(false)}
        onImportComplete={(id) => {
          setSelectedImportId(id);
          setImportModalOpen(false);
          void loadDashboard();
        }}
      />
    </>
  );
}
