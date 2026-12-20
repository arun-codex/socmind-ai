"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  Box,
  ChevronRight,
  Download,
  FolderKanban,
  GitBranch,
  Globe2,
  KeyRound,
  Laptop,
  LockKeyholeOpen,
  Maximize2,
  Play,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  Upload,
  UsersRound,
  Wifi,
} from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type {
  Alert,
  DockerContainerItem,
  ImportJob,
  Incident,
  InfraOverview,
  OverviewMetrics,
  SeverityLevel,
  ThreatMapData,
  User,
  WebsiteItem,
} from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useTheme } from "@/components/theme-provider";
import { useSocStore } from "@/store/use-soc-store";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { ActivityChart } from "@/components/charts/activity-chart";
import { SeverityDonut } from "@/components/charts/severity-donut";
import { AlertDrawer } from "@/components/features/alert-drawer";
import { ImportDialog } from "@/components/features/import-dialog";
import { WorldThreatMap } from "@/components/features/world-threat-map";
import { AnimatedCounter } from "@/components/ui/animated-counter";
import { AlertStateBadge, RiskGauge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton, TableSkeleton } from "@/components/ui/skeleton";

export default function OverviewPage() {
  const router = useRouter();
  const { selectedImportId, setSelectedImportId, isOnline } = useAuth();
  const { resolved } = useTheme();
  const { dataMode, openCopilot } = useSocStore();

  const [imports, setImports] = useState<ImportJob[]>([]);
  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [threatMap, setThreatMap] = useState<ThreatMapData | null>(null);
  const [infraOverview, setInfraOverview] = useState<InfraOverview | null>(null);
  const [websites, setWebsites] = useState<WebsiteItem[]>([]);
  const [dockerContainers, setDockerContainers] = useState<DockerContainerItem[]>([]);
  const [netDevices, setNetDevices] = useState<Array<{ id: string; ip_address: string | null; mac_address: string; hostname: string | null; status: string; is_known: boolean }>>([]);
  const [hostHealth, setHostHealth] = useState<Awaited<ReturnType<typeof api.listHostHealth>>["items"]>([]);
  const [hostLogs, setHostLogs] = useState<Awaited<ReturnType<typeof api.listEndpointEvents>>["items"]>([]);
  const [infraTimeline, setInfraTimeline] = useState<Array<{ id: string; kind: string; severity: string; title: string; summary: string; asset_name: string; timestamp: string }>>([]);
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
      const [impRes, ovRes, alRes, incRes, usrRes, tmRes, infRes, webRes, docRes, netRes, metRes, tlRes, logRes] = await Promise.all([
        api.listImports(50),
        api.getOverview({ import_id: scopeImport, data_mode: dataMode }),
        api.listAlerts({ import_id: scopeImport, data_mode: dataMode, limit: 25 }),
        api.listIncidents({ data_mode: dataMode, limit: 50 }),
        api.listUsers(false, 100),
        api.getThreatMap({ data_mode: dataMode }).catch(() => null),
        api.getInfraOverview(dataMode).catch(() => null),
        api.listInfraWebsites(dataMode).catch(() => null),
        api.listDockerContainers(undefined, dataMode).catch(() => null),
        api.listNetworkDevices(undefined, dataMode, { exclude_virtual: true }).catch(() => null),
        api.listHostHealth(dataMode).catch(() => null),
        api.getInfraTimeline(dataMode, 12).catch(() => null),
        api.listEndpointEvents(undefined, dataMode).catch(() => null),
      ]);
      if (reqId !== reqIdRef.current) return; // ignore stale response from prior mode/filter
      setImports(impRes.items);
      setMetrics(ovRes);
      setAlerts(alRes.items);
      setIncidents(incRes.items);
      setUsers(usrRes.items);
      setThreatMap(tmRes);
      setInfraOverview(infRes);
      setWebsites(webRes?.items || []);
      setDockerContainers(docRes?.items || []);
      setNetDevices(netRes?.items || []);
      setHostHealth(metRes?.items || []);
      setHostLogs(logRes?.items || []);
      setInfraTimeline(tlRes?.items || []);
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

  const infraStream = useInfraStream(() => {
    void loadDashboard();
  });

  const exportDashboardCsv = () => {
    const header = "alert_id,window_start,source_ip,asset_ref,severity,risk,state,rules\n";
    const rows = alerts
      .map(
        (a) =>
          `"${a.id}","${a.window_start}","${a.facts.edge_intelligence ? "Local observation" : a.source_ip}","${a.facts.edge_asset_name || a.asset_ref}","${a.severity}",${a.risk},"${a.state}","${a.rule_ids.join(" ")}"`
      )
      .join("\n");
    const blob = new Blob([header + rows], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `socmind-${dataMode}-overview.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const totalEvents = metrics ? metrics.timeline.reduce((sum, b) => sum + b.total, 0) : 0;
  const openAlerts = alerts.filter((a) => ["new", "investigating", "escalated"].includes(a.state));
  const openAlertsCount = metrics?.open_alerts ?? openAlerts.length;
  const criticalOpen = metrics?.open_critical ?? openAlerts.filter((a) => a.severity === "critical").length;
  const closedIncidents = metrics?.closed_incidents ?? incidents.filter((i) => i.state === "closed").length;
  const topOpenAlert = metrics?.top_open_alert !== undefined ? metrics.top_open_alert : (openAlerts[0] ?? null);
  const totalGroups = alerts[0]?.facts.batch_group_count;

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

      {/* Modern Command Status & Actions Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-surface px-3.5 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-3 text-muted">
          <span className="inline-flex items-center gap-1.5">
            <Radio className={`h-3.5 w-3.5 ${infraStream.status === "connected" ? "text-emerald-500" : "text-amber-500"}`} />
            Stream: <strong className={infraStream.status === "connected" ? "text-emerald-500" : "text-amber-500"}>{infraStream.status}</strong>
          </span>
          {lastRefreshedAt && <span>Synced {lastRefreshedAt.toLocaleTimeString()}</span>}
          <span>Assets: <strong className="text-ink">{infraOverview?.total_assets ?? 0}</strong></span>
          <span>Collectors: <strong className="text-ink">{infraOverview?.collectors_healthy ?? 0}/{infraOverview?.collectors_total ?? 0}</strong></span>
          <span className="hidden sm:inline">Gemini telemetry: <strong className="text-ink">disabled</strong></span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Button variant="ghost" size="sm" onClick={() => void loadDashboard()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button variant="ghost" size="sm" onClick={exportDashboardCsv} disabled={alerts.length === 0}>
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </Button>
          <Link href="/threat-map">
            <Button variant="default" size="sm">
              <Globe2 className="h-3.5 w-3.5" />
              Full Threat Map
            </Button>
          </Link>
        </div>
      </div>

      {/* Embedded Global Threat Map + Infrastructure Health (always visible even when empty) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <Card className="xl:col-span-8 overflow-hidden">
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <div className="flex items-center gap-2">
              <Globe2 className="h-4 w-4 text-primary" />
              <CardTitle className="text-sm">Global Threat Map</CardTitle>
              <span className="text-[11px] text-muted">
                ({dataMode === "demo" ? "Synthetic Geo" : "Approximate GeoIP · no fake attacks"})
              </span>
            </div>
            <Link href="/threat-map" className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
              Expand <Maximize2 className="h-3 w-3" />
            </Link>
          </CardHeader>
          <WorldThreatMap
            data={threatMap}
            visibleMarkers={threatMap?.markers || []}
            visibleArcs={threatMap?.arcs || []}
            theme={resolved}
            visualMode="soc"
            heightClass="h-[290px]"
            compact
            loading={loading}
            onSelectThreat={() => router.push("/threat-map")}
          />
        </Card>

        <Card className="xl:col-span-4 flex flex-col justify-between">
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <CardTitle className="text-sm">Infrastructure Health</CardTitle>
            <Link href="/infrastructure/command-center" className="text-xs font-medium text-primary hover:underline">
              Command Center →
            </Link>
          </CardHeader>
          <div className="grid grid-cols-2 gap-2 p-3 text-xs">
            {[
              { label: "Websites", count: infraOverview?.by_type?.website ?? 0, href: "/infrastructure/websites", Icon: Globe2 },
              { label: "Cloud Servers", count: infraOverview?.by_type?.vm ?? 0, href: "/infrastructure/servers", Icon: Server },
              { label: "Docker Hosts", count: infraOverview?.by_type?.docker_host ?? 0, href: "/infrastructure/docker", Icon: Box },
              { label: "Wi-Fi & Net", count: infraOverview?.by_type?.router ?? 0, href: "/infrastructure/networks", Icon: Wifi },
              { label: "Endpoints", count: infraOverview?.by_type?.endpoint ?? 0, href: "/infrastructure/endpoints", Icon: Laptop },
              { label: "GitHub Repos", count: infraOverview?.by_type?.github_repo ?? 0, href: "/infrastructure/github", Icon: GitBranch },
            ].map(({ label, count, href, Icon }) => (
              <Link
                key={label}
                href={href}
                className="flex items-center justify-between rounded-lg border border-border px-2.5 py-2 hover:border-primary/50 transition-colors"
              >
                <span className="flex items-center gap-1.5 text-ink font-medium truncate">
                  <Icon className="h-3.5 w-3.5 text-primary shrink-0" />
                  <span className="truncate">{label}</span>
                </span>
                <span className="tabular-nums text-muted ml-1">{count}</span>
              </Link>
            ))}
          </div>
          <div className="border-t border-border px-3 py-2 flex items-center justify-between text-[11px] text-muted">
            <span>Online assets: <strong className="text-ink">{infraOverview?.by_status?.online ?? 0}</strong></span>
            <span>Open infra incidents: <strong className="text-ink">{infraOverview?.open_incidents ?? 0}</strong></span>
          </div>
        </Card>
      </div>

      {/* Unified Live Infrastructure Monitoring Widgets (real DB data only; honest empty states) */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Website Monitoring Widget */}
        <Card className="flex flex-col">
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <CardTitle className="text-xs font-semibold flex items-center gap-1.5">
              <Globe2 className="h-3.5 w-3.5 text-primary" /> Websites
            </CardTitle>
            <Link href="/infrastructure/websites" className="text-[11px] text-primary hover:underline">Manage →</Link>
          </CardHeader>
          <div className="p-3 space-y-2 text-xs flex-1">
            {websites.length === 0 ? (
              <p className="text-muted">No websites enrolled in {dataMode} mode. <Link href="/infrastructure/websites" className="text-primary underline">Add website</Link>.</p>
            ) : (
              websites.slice(0, 4).map((w) => (
                <div key={w.id} className="flex items-center justify-between gap-2 rounded-lg border border-border px-2.5 py-1.5">
                  <div className="min-w-0">
                    <div className="font-medium text-ink truncate">{w.name}</div>
                    <div className="text-[10px] text-muted truncate">
                      {w.latest_check?.status_code ? `HTTP ${w.latest_check.status_code}` : w.status}
                      {w.latest_check?.response_time_ms != null ? ` · ${w.latest_check.response_time_ms} ms` : ""}
                      {w.latest_check?.tls_days_remaining != null ? ` · TLS ${w.latest_check.tls_days_remaining}d` : ""}
                    </div>
                  </div>
                  <span className={`h-2 w-2 rounded-full shrink-0 ${w.status === "online" ? "bg-emerald-500" : w.status === "offline" ? "bg-rose-500" : "bg-amber-500"}`} />
                </div>
              ))
            )}
          </div>
        </Card>

        {/* Server / Host Telemetry Widget */}
        <Card className="flex flex-col">
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <CardTitle className="text-xs font-semibold flex items-center gap-1.5">
              <Server className="h-3.5 w-3.5 text-primary" /> Server & Host Metrics
            </CardTitle>
            <Link href="/infrastructure/servers" className="text-[11px] text-primary hover:underline">Details →</Link>
          </CardHeader>
          <div className="p-3 space-y-2 text-xs flex-1">
            {hostHealth.length === 0 ? (
              <p className="text-muted">No host telemetry yet in {dataMode} mode. <Link href="/infrastructure/integrations" className="text-primary underline">Enroll collector</Link>.</p>
            ) : hostHealth.slice(0, 4).map(host => {
              const readings = Object.values(host.metrics);
              const latestAt = Math.max(0, ...readings.map(m => Date.parse(m.recorded_at)));
              const stale = !latestAt || Date.now() - latestAt > 5 * 60 * 1000;
              const logs = hostLogs.filter(e => e.asset_id === host.id).slice(0, 2);
              return <div key={host.id} className="rounded-lg border border-border p-2.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-1">
                  <span className="font-medium text-ink">{host.name}</span>
                  <span className={stale ? "text-amber-500" : "text-emerald-500"}>{stale ? "Stale / no samples" : "Fresh"}</span>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  {[["CPU", "cpu_percent", "%"], ["RAM", "memory_percent", "%"], ["Disk", "disk_percent", "%"], ["Load 1m", "load_1m", ""]].map(([label, key, unit]) => {
                    const m = host.metrics[key];
                    return <div key={key} className="rounded-md bg-bg/60 p-1.5">
                      <div className="text-[10px] text-muted">{label}</div>
                      <div className="text-sm font-semibold tabular-nums text-ink">{m ? m.value.toFixed(1) + unit : "—"}</div>
                    </div>;
                  })}
                </div>
                {logs.map(e => <div key={e.id} className="text-[11px] text-muted break-words">{e.summary} · {new Date(e.recorded_at).toLocaleTimeString()}</div>)}
                <Link href="/infrastructure/endpoints" className="text-[11px] text-primary hover:underline">Host logs →</Link>
              </div>;
            })}
          </div>
        </Card>

        {/* Wi-Fi & Network Devices Widget */}
        <Card className="flex flex-col">
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <CardTitle className="text-xs font-semibold flex items-center gap-1.5">
              <Wifi className="h-3.5 w-3.5 text-primary" /> Wi-Fi & Network
            </CardTitle>
            <Link href="/infrastructure/networks" className="text-[11px] text-primary hover:underline">Devices →</Link>
          </CardHeader>
          <div className="p-3 space-y-2 text-xs flex-1">
            {netDevices.length === 0 ? (
              <p className="text-muted">No local devices observed in {dataMode} mode. <Link href="/infrastructure/networks" className="text-primary underline">Open Networks</Link>.</p>
            ) : (
              <>
                <div className="flex items-center justify-between text-[11px] text-muted">
                  <span>Observed: <strong className="text-ink">{netDevices.length}</strong></span>
                  <span>Unknown: <strong className="text-amber-500">{netDevices.filter((d) => !d.is_known).length}</strong></span>
                </div>
                {netDevices.slice(0, 3).map((d) => (
                  <div key={d.id} className="flex items-center justify-between rounded-lg border border-border px-2.5 py-1.5">
                    <span className="font-mono truncate text-ink">{d.ip_address || d.mac_address}</span>
                    <span className="text-[10px] text-muted shrink-0 ml-2">{d.is_known ? "known" : "new"}</span>
                  </div>
                ))}
              </>
            )}
          </div>
        </Card>

        {/* Docker Containers Widget */}
        <Card className="flex flex-col">
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <CardTitle className="text-xs font-semibold flex items-center gap-1.5">
              <Box className="h-3.5 w-3.5 text-primary" /> Docker Containers
            </CardTitle>
            <Link href="/infrastructure/docker" className="text-[11px] text-primary hover:underline">Containers →</Link>
          </CardHeader>
          <div className="p-3 space-y-2 text-xs flex-1">
            {dockerContainers.length === 0 ? (
              <p className="text-muted">No container snapshots in {dataMode} mode. <Link href="/infrastructure/docker" className="text-primary underline">Open Docker</Link>.</p>
            ) : (
              <>
                <div className="flex items-center justify-between text-[11px] text-muted">
                  <span>Running: <strong className="text-emerald-500">{dockerContainers.filter((c) => c.state === "running").length}</strong></span>
                  <span>Stopped: <strong className="text-ink">{dockerContainers.filter((c) => c.state !== "running").length}</strong></span>
                </div>
                {dockerContainers.slice(0, 3).map((c) => (
                  <div key={c.container_name} className="flex items-center justify-between rounded-lg border border-border px-2.5 py-1.5">
                    <span className="font-mono truncate text-ink">{c.container_name}</span>
                    <span className={`text-[10px] shrink-0 ml-2 ${c.state === "running" ? "text-emerald-500" : "text-rose-500"}`}>{c.state}</span>
                  </div>
                ))}
              </>
            )}
          </div>
        </Card>
      </div>

      {/* Unified Operational Timeline (when real infra telemetry exists) */}
      {infraTimeline.length > 0 && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between py-2.5 px-4 border-b border-border">
            <CardTitle className="text-xs font-semibold">Recent Infrastructure Telemetry ({infraTimeline.length})</CardTitle>
            <Link href="/infrastructure/command-center" className="text-[11px] text-primary hover:underline">Full Timeline →</Link>
          </CardHeader>
          <div className="divide-y divide-border/60 px-4 py-1 text-xs max-h-56 overflow-y-auto">
            {infraTimeline.slice(0, 6).map((ev) => (
              <div key={ev.id} className="py-2 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="font-medium text-ink">{ev.title}</span>
                  <span className="text-muted ml-1.5">({ev.asset_name})</span>
                  <div className="text-[11px] text-muted truncate">{ev.summary}</div>
                </div>
                <span className="text-[10px] text-muted shrink-0 tabular-nums">{new Date(ev.timestamp).toLocaleTimeString()}</span>
              </div>
            ))}
          </div>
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
                    <span className="text-muted font-medium tabular-nums">{topOpenAlert.facts.edge_intelligence ? "Local observation" : topOpenAlert.source_ip}</span>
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
                              {a.facts.edge_intelligence ? "Local observation" : a.source_ip} · {a.facts.edge_asset_name || a.asset_ref} · {formatUtcTime(a.window_start)} UTC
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
