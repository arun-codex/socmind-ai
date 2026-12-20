"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Check,
  Edit3,
  Gauge,
  Radio,
  RefreshCw,
  Router,
  ShieldAlert,
  ShieldCheck,
  Signal,
  Wifi,
} from "lucide-react";
import { useSocStore } from "@/store/use-soc-store";
import { api } from "@/lib/api";
import type { InfraMetricPoint } from "@/lib/types";
import { useAuth } from "@/components/auth-provider";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { NacPanel } from "@/components/features/nac-panel";

interface NetDevice {
  id: string;
  asset_id: string;
  mac_address: string;
  ip_address: string | null;
  ipv6_addresses?: string[];
  hostname: string | null;
  vendor: string | null;
  interface?: string | null;
  is_virtual?: boolean;
  status: string;
  is_known: boolean;
  first_seen_at: string;
  last_seen_at: string;
}

interface NetSummary {
  data_mode: string;
  asset_id: string | null;
  status: string;
  last_seen_at: string | null;
  wifi_info: {
    ssid?: string;
    interface?: string;
    bssid?: string;
    gateway?: string;
    subnet?: string;
    signal_dbm?: number;
    freq_mhz?: number;
    rx_bitrate_mbps?: number;
    tx_bitrate_mbps?: number;
    rx_bytes?: number;
    tx_bytes?: number;
    gateway_latency_ms?: number;
    packet_loss_pct?: number;
  } | null;
  capabilities: Record<string, boolean>;
  counts: {
    wifi_total: number;
    wifi_online: number;
    wifi_stale: number;
    wifi_known: number;
    wifi_unknown: number;
    virtual_excluded: number;
  };
  disclaimer: string;
}

function fmtBytes(b?: number): string {
  if (b == null || Number.isNaN(b)) return "N/A";
  if (b >= 1e9) return `${(b / 1e9).toFixed(2)} GB`;
  if (b >= 1e6) return `${(b / 1e6).toFixed(1)} MB`;
  if (b >= 1e3) return `${(b / 1e3).toFixed(1)} KB`;
  return `${b} B`;
}

function statusPillClass(status: string): string {
  if (status === "online") return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
  if (status === "stale") return "bg-amber-500/15 text-amber-600 dark:text-amber-400";
  if (status === "unreachable" || status === "offline") return "bg-rose-500/15 text-rose-600 dark:text-rose-400";
  return "bg-slate-500/15 text-muted";
}

export default function NetworksPage() {
  const { dataMode } = useSocStore();
  const { session } = useAuth();
  const isAdmin = session?.user.role === "admin";

  const [summary, setSummary] = useState<NetSummary | null>(null);
  const [routerStatus, setRouterStatus] = useState<{
    configured: boolean;
    authenticated: boolean;
    integration_mode?: "syslog" | "edge" | "hybrid";
    asset_id?: string;
    status: string;
    stale?: boolean;
    last_seen_at?: string | null;
    sources?: {
      syslog?: { status: string; last_received_at?: string | null; events_total?: number };
      polling?: { status: string; last_received_at?: string | null };
      local_wifi?: { status: string; last_received_at?: string | null; ssid?: string; interface?: string };
    };
    router_info: Record<string, unknown> | null;
  } | null>(null);
  const [routerEvents, setRouterEvents] = useState<Array<{
    id: string;
    severity: string;
    title: string;
    summary: string;
    status: string;
    category: string;
    event_category?: string;
    source?: string;
    occurrences?: number;
    last_event_at?: string;
    opened_at: string;
  }>>([]);
  const [activeTab, setActiveTab] = useState<
    "overview" | "devices" | "traffic" | "radios" | "cellular" | "health" | "events" | "access"
  >("overview");
  const [integrationMode, setIntegrationMode] = useState<"syslog" | "edge" | "hybrid">("hybrid");
  const [deviceQuery, setDeviceQuery] = useState("");
  const [eventSeverity, setEventSeverity] = useState("");
  const [devices, setDevices] = useState<NetDevice[]>([]);
  const [metrics, setMetrics] = useState<InfraMetricPoint[]>([]);
  const [showVirtual, setShowVirtual] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const sseDebounceRef = React.useRef<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sum, dev, met, rStat, rEvs] = await Promise.all([
        api.getNetworkSummary(dataMode),
        api.listNetworkDevices(undefined, dataMode, { exclude_virtual: !showVirtual }),
        api.queryInfraMetrics({ hours: 6, data_mode: dataMode }),
        api.getRouterStatus(dataMode).catch(() => null),
        api.getRouterEvents(dataMode).catch(() => null),
      ]);
      setSummary(sum);
      setDevices(dev.items);
      setMetrics(met.items);
      setRouterStatus(rStat);
      if (rStat?.integration_mode) setIntegrationMode(rStat.integration_mode);
      setRouterEvents(rEvs?.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load network telemetry.");
    } finally {
      setLoading(false);
    }
  }, [dataMode, showVirtual]);

  useEffect(() => {
    void load();
  }, [load]);

  // Debounce SSE-triggered refreshes (1500 ms) to prevent excessive API polling bursts
  const stream = useInfraStream(() => {
    if (sseDebounceRef.current !== null) return;
    sseDebounceRef.current = window.setTimeout(() => {
      sseDebounceRef.current = null;
      void load();
    }, 1500);
  });

  useEffect(() => {
    return () => {
      if (sseDebounceRef.current !== null) window.clearTimeout(sseDebounceRef.current);
    };
  }, []);

  const handleRenameSave = async (id: string) => {
    try {
      await api.updateNetworkDevice(id, { hostname: editName });
      setEditingId(null);
      setEditName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to rename device.");
    }
  };

  const handleToggleTrust = async (d: NetDevice) => {
    try {
      await api.updateNetworkDevice(d.id, { is_known: !d.is_known });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update device trust.");
    }
  };

  const latencySeries = useMemo(
    () => metrics.filter((m) => m.metric_name === "gateway_latency_ms").slice(0, 24).reverse(),
    [metrics]
  );
  const signalSeries = useMemo(
    () => metrics.filter((m) => m.metric_name === "wifi_signal_dbm").slice(0, 24).reverse(),
    [metrics]
  );
  const downSeries = useMemo(
    () => metrics.filter((m) => m.metric_name === "net_download_kbps").slice(0, 24).reverse(),
    [metrics]
  );
  const upSeries = useMemo(
    () => metrics.filter((m) => m.metric_name === "net_upload_kbps").slice(0, 24).reverse(),
    [metrics]
  );

  const wifi = summary?.wifi_info;
  const maxLat = Math.max(1, ...latencySeries.map((m) => m.metric_value));
  const maxBw = Math.max(1, ...downSeries.map((m) => m.metric_value), ...upSeries.map((m) => m.metric_value));
  const handleModeChange = async (mode: "syslog" | "edge" | "hybrid") => {
    setIntegrationMode(mode);
    if (!isAdmin || dataMode !== "live") return;
    try {
      await api.updateRouterMode(mode, routerStatus?.asset_id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save integration mode.");
    }
  };

  const exportRouterEventsCsv = () => {
    const header = "timestamp,severity,category,source,occurrences,title,summary\n";
    const rows = routerEvents
      .map(
        (ev) =>
          `"${ev.last_event_at || ev.opened_at}","${ev.severity}","${ev.event_category || ev.category}","${ev.source || "router"}",${ev.occurrences ?? 1},"${ev.title.replace(/"/g, '""')}","${ev.summary.replace(/"/g, '""')}"`
      )
      .join("\n");
    const blob = new Blob([header + rows], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "socmind-router-events.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredDevices = useMemo(() => {
    const q = deviceQuery.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter(
      (d) =>
        (d.hostname || "").toLowerCase().includes(q) ||
        (d.ip_address || "").toLowerCase().includes(q) ||
        d.mac_address.toLowerCase().includes(q)
    );
  }, [deviceQuery, devices]);

  const filteredEvents = useMemo(() => {
    if (!eventSeverity) return routerEvents;
    return routerEvents.filter((ev) => ev.severity === eventSeverity);
  }, [eventSeverity, routerEvents]);

  const realWifiDevices = devices.filter((d) => !d.is_virtual);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2 text-ink">
            <Wifi className="h-5 w-5 text-primary" />
            Wi-Fi &amp; Network Monitoring
            {wifi?.ssid && (
              <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                SSID: {wifi.ssid} ({wifi.interface || "wlan0"})
              </span>
            )}
          </h1>
          <p className="text-xs text-muted mt-0.5">
            {wifi?.gateway ? `Gateway: ${wifi.gateway} · Subnet: ${wifi.subnet || "192.168.1.0/24"} · ` : ""}
            Stream:{" "}
            <strong className={stream.status === "connected" ? "text-emerald-500" : "text-amber-500"}>
              {stream.status}
            </strong>
            {summary?.last_seen_at && ` · Updated ${new Date(summary.last_seen_at).toLocaleTimeString()}`}
            {" · No packet payloads or browsing history collected."}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant={showVirtual ? "primary" : "default"} size="sm" onClick={() => setShowVirtual((v) => !v)}>
            {showVirtual ? "Showing Virtual/Docker" : `Hide Virtual (${summary?.counts.virtual_excluded ?? 0})`}
          </Button>
          <Button variant="default" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 mr-1 ${loading ? "animate-spin" : ""}`} /> Refresh
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-500 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {/* Phase 4.18 Router Intelligence Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-border pb-2" role="tablist" aria-label="Router intelligence sections">
        {(
          [
            ["overview", "Overview"],
            ["devices", "Connected Devices"],
            ["traffic", "Network Traffic"],
            ["radios", "Wi-Fi Radios"],
            ["cellular", "Cellular / 5G"],
            ["health", "Router Health"],
            ["events", "Security Events"],
            ["access", "Access Control"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={activeTab === key}
            onClick={() => setActiveTab(key)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              activeTab === key
                ? "bg-primary text-white"
                : "text-muted hover:bg-surface-hover hover:text-ink"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Phase 5.0 3-Mode Integration Selector */}
      <Card className="p-3.5 text-xs flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-ink">Integration Mode:</span>
          {(
            [
              ["syslog", "Direct Syslog (UDP 5514)"],
              ["edge", "Secure Edge Collector (HTTPS)"],
              ["hybrid", "Hybrid Monitoring"],
            ] as const
          ).map(([mode, label]) => (
            <button
              key={mode}
              type="button"
              onClick={() => void handleModeChange(mode)}
              className={`rounded-md px-2.5 py-1 font-medium border transition ${
                integrationMode === mode
                  ? "bg-primary text-white border-primary"
                  : "bg-surface text-muted border-border hover:text-ink"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted">
          <span>
            Direct Syslog:{" "}
            <strong
              className={
                routerStatus?.sources?.syslog?.status === "active"
                  ? "text-emerald-500"
                  : routerStatus?.sources?.syslog?.status === "stale"
                  ? "text-amber-500"
                  : "text-ink"
              }
            >
              {routerStatus?.sources?.syslog?.status || "unconfigured"}
            </strong>
            {routerStatus?.sources?.syslog?.events_total ? ` (${routerStatus.sources.syslog.events_total})` : ""}
          </span>
          <span>
            Polling:{" "}
            <strong className={routerStatus?.sources?.polling?.status === "active" ? "text-emerald-500" : "text-ink"}>
              {routerStatus?.sources?.polling?.status || "awaiting_auth"}
            </strong>
          </span>
          <span>
            Local Wi-Fi:{" "}
            <strong className={routerStatus?.sources?.local_wifi?.status === "active" ? "text-emerald-500" : "text-ink"}>
              {routerStatus?.sources?.local_wifi?.status || "unconfigured"}
            </strong>
          </span>
        </div>
      </Card>

      {/* Router Authentication Status Banner (honest, never fabricates router-wide metrics) */}
      {routerStatus && !routerStatus.authenticated && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-ink flex flex-wrap items-center justify-between gap-2">
          <span>
            <strong>Router-wide telemetry awaiting authentication:</strong>{" "}
            <span className="text-muted">
              Local <code className="font-mono">wlan0</code> telemetry is live below. To unlock Airtel AAP4221ZY WAN, CPU/RAM, 2.4/5 GHz radio, and 5G/cellular metrics, run <code className="font-mono">collector/router_collector.py</code> with an authorized local session or SNMPv3 read-only credentials.
            </span>
          </span>
        </div>
      )}

      {activeTab === "cellular" && (() => {
        const cell = (routerStatus?.router_info?.cellular as Record<string, unknown> | undefined) || undefined;
        const fields: Array<[string, unknown, string]> = [
          ["Technology", cell?.network_type, ""],
          ["Band", cell?.band, ""],
          ["RSRP", cell?.rsrp_dbm, " dBm"],
          ["RSRQ", cell?.rsrq_db, " dB"],
          ["RSSI", cell?.rssi_dbm, " dBm"],
          ["SINR", cell?.sinr_db, " dB"],
        ];
        return (
          <Card className="p-5 text-xs space-y-3">
            <div className="font-semibold text-sm text-ink">Cellular / 5G Signal Quality</div>
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              {fields.map(([label, val, unit]) => (
                <div key={label} className="rounded-lg border border-border p-3">
                  <div className="text-[10px] text-muted">{label}</div>
                  <div className="mt-1 text-sm font-semibold tabular-nums text-ink">
                    {val != null && val !== "" ? `${String(val)}${unit}` : "Unavailable"}
                  </div>
                </div>
              ))}
            </div>
            {!cell && (
              <p className="text-muted">
                No authenticated cellular/5G telemetry received yet. No values are fabricated.
              </p>
            )}
          </Card>
        );
      })()}

      {activeTab === "radios" && (() => {
        const radios = (routerStatus?.router_info?.radios as Record<string, Record<string, unknown>> | undefined) || undefined;
        const r2g = radios?.["2g"];
        const r5g = radios?.["5g"];
        return (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            {(
              [
                ["2.4 GHz Radio", r2g],
                ["5 GHz Radio", r5g],
              ] as const
            ).map(([title, r]) => (
              <Card key={String(title)} className="p-4 space-y-2">
                <div className="font-semibold text-sm text-ink">{title}</div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded border border-border p-2"><div className="text-[10px] text-muted">Status</div><div className="font-medium mt-0.5">{r?.enabled === true ? "Enabled" : r?.enabled === false ? "Disabled" : "Unavailable"}</div></div>
                  <div className="rounded border border-border p-2"><div className="text-[10px] text-muted">Channel</div><div className="font-medium mt-0.5">{r?.channel != null ? String(r.channel) : "Unavailable"}</div></div>
                  <div className="rounded border border-border p-2"><div className="text-[10px] text-muted">SSID</div><div className="font-medium mt-0.5">{r?.ssid != null ? String(r.ssid) : "Unavailable"}</div></div>
                  <div className="rounded border border-border p-2"><div className="text-[10px] text-muted">Clients</div><div className="font-medium mt-0.5">{r?.clients != null ? String(r.clients) : "Unavailable"}</div></div>
                </div>
              </Card>
            ))}
            <div className="md:col-span-2 text-[11px] text-muted">
              Workstation <code className="font-mono">wlan0</code> link (separate from router-wide radios):{" "}
              <strong>{wifi?.freq_mhz ? `${(wifi.freq_mhz / 1000).toFixed(2)} GHz` : "N/A"}</strong> ·{" "}
              <strong>{wifi?.signal_dbm != null ? `${wifi.signal_dbm} dBm` : "N/A"}</strong>
            </div>
          </div>
        );
      })()}

      {activeTab === "health" && (
        <Card className="p-5 text-xs space-y-2">
          <div className="font-semibold text-sm text-ink">Router System Health</div>
          {routerStatus?.authenticated && routerStatus.router_info ? (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-1">
              <div className="rounded-lg border border-border p-3"><div className="text-muted">Model</div><div className="font-semibold mt-1">{String(routerStatus.router_info.model || "Unavailable")}</div></div>
              <div className="rounded-lg border border-border p-3"><div className="text-muted">Firmware</div><div className="font-semibold mt-1">{String(routerStatus.router_info.firmware || "Unavailable")}</div></div>
              <div className="rounded-lg border border-border p-3"><div className="text-muted">CPU</div><div className="font-semibold mt-1">{routerStatus.router_info.cpu_percent != null ? `${String(routerStatus.router_info.cpu_percent)}%` : "Unavailable"}</div></div>
              <div className="rounded-lg border border-border p-3"><div className="text-muted">Memory</div><div className="font-semibold mt-1">{routerStatus.router_info.memory_percent != null ? `${String(routerStatus.router_info.memory_percent)}%` : "Unavailable"}</div></div>
            </div>
          ) : (
            <p className="text-muted">
              Model, firmware, CPU, memory, and uptime require authenticated router collection. Gateway ping ({wifi?.gateway || "192.168.1.1"}) is reachable ({wifi?.gateway_latency_ms != null ? `${wifi.gateway_latency_ms.toFixed(1)} ms` : "N/A"}).
            </p>
          )}
        </Card>
      )}

      {activeTab === "access" && <NacPanel />}

      {activeTab === "events" && (
        <Card className="p-4 text-xs space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-sm text-ink">Router &amp; Network Events ({filteredEvents.length})</div>
            <div className="flex items-center gap-2">
              <select
                aria-label="Filter router event severity"
                value={eventSeverity}
                onChange={(e) => setEventSeverity(e.target.value)}
                className="rounded border border-border bg-surface px-2 py-1 text-xs"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <Button variant="default" size="sm" onClick={exportRouterEventsCsv} disabled={filteredEvents.length === 0}>
                Export CSV
              </Button>
            </div>
          </div>
          {filteredEvents.length === 0 ? (
            <p className="text-muted py-3">No router or network events match the current filter.</p>
          ) : (
            <div className="divide-y divide-border/60">
              {filteredEvents.map((ev) => (
                <div key={ev.id} className="py-2 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="font-medium text-ink">{ev.title}</span>
                    <span className="ml-2 rounded bg-slate-500/15 px-1.5 py-0.5 text-[10px] text-muted">{ev.event_category || ev.category}</span>
                    {(ev.occurrences ?? 1) > 1 && (
                      <span className="ml-1.5 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-semibold text-primary">
                        ×{ev.occurrences}
                      </span>
                    )}
                    <div className="text-[11px] text-muted truncate">{ev.summary}</div>
                  </div>
                  <span className="text-[10px] text-muted shrink-0 uppercase">{ev.severity} · {ev.status}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* 6 Wi-Fi KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        <Card>
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Signal Strength</span><Signal className="h-3.5 w-3.5 text-primary" />
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {wifi?.signal_dbm != null ? `${wifi.signal_dbm} dBm` : "N/A"}
            </div>
            <div className="text-[10px] text-muted">{wifi?.freq_mhz ? `${(wifi.freq_mhz / 1000).toFixed(2)} GHz` : "No radio data"}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Link Speed (RX / TX)</span><Gauge className="h-3.5 w-3.5 text-primary" />
            </div>
            <div className="mt-1 text-lg font-semibold tabular-nums text-ink">
              {wifi?.rx_bitrate_mbps != null ? `${Math.round(wifi.rx_bitrate_mbps)}` : "—"} / {wifi?.tx_bitrate_mbps != null ? `${Math.round(wifi.tx_bitrate_mbps)}` : "—"}
            </div>
            <div className="text-[10px] text-muted">Mbps negotiated</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Gateway Latency</span><Router className="h-3.5 w-3.5 text-primary" />
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {wifi?.gateway_latency_ms != null ? `${wifi.gateway_latency_ms.toFixed(1)} ms` : "N/A"}
            </div>
            <div className="text-[10px] text-muted">
              Loss: {wifi?.packet_loss_pct != null ? `${wifi.packet_loss_pct}%` : "N/A"}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Wi-Fi Devices</span><Wifi className="h-3.5 w-3.5 text-primary" />
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">{summary?.counts.wifi_total ?? 0}</div>
            <div className="text-[10px] text-muted">
              {summary?.counts.wifi_online ?? 0} online · {summary?.counts.wifi_stale ?? 0} stale
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Trust State</span><ShieldCheck className="h-3.5 w-3.5 text-primary" />
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">{summary?.counts.wifi_known ?? 0} / {summary?.counts.wifi_total ?? 0}</div>
            <div className="text-[10px] text-muted">{summary?.counts.wifi_unknown ?? 0} unreviewed</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Local Bytes (RX / TX)</span><Activity className="h-3.5 w-3.5 text-primary" />
            </div>
            <div className="mt-1 text-sm font-semibold tabular-nums text-ink">{fmtBytes(wifi?.rx_bytes)}</div>
            <div className="text-[10px] text-muted">TX: {fmtBytes(wifi?.tx_bytes)}</div>
          </CardContent>
        </Card>
      </div>

      {/* Topology + Historical Charts */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Interactive Network Topology SVG */}
        <Card className="xl:col-span-5">
          <CardHeader className="py-2.5 px-4 border-b border-border">
            <CardTitle className="text-sm">Observed Wi-Fi Topology</CardTitle>
          </CardHeader>
          <CardContent className="p-4">
            <svg viewBox="0 0 420 220" className="w-full h-52" role="img" aria-label="Observed Wi-Fi topology diagram">
              {/* Gateway Node */}
              <circle cx="70" cy="110" r="24" fill="rgba(14,165,233,0.15)" stroke="#0EA5E9" strokeWidth="2" />
              <text x="70" y="114" textAnchor="middle" fontSize="10" fill="currentColor" fontWeight="600">GW</text>
              <text x="70" y="150" textAnchor="middle" fontSize="9" fill="currentColor" opacity="0.75">
                {wifi?.gateway || "192.168.1.1"}
              </text>

              {/* Link GW -> wlan0 */}
              <line x1="94" y1="110" x2="180" y2="110" stroke="#10B981" strokeWidth="2" strokeDasharray="4 3" />

              {/* Collector Node */}
              <circle cx="204" cy="110" r="24" fill="rgba(37,99,235,0.15)" stroke="#2563EB" strokeWidth="2" />
              <text x="204" y="113" textAnchor="middle" fontSize="9" fill="currentColor" fontWeight="600">
                {wifi?.interface || "wlan0"}
              </text>
              <text x="204" y="150" textAnchor="middle" fontSize="9" fill="currentColor" opacity="0.75">
                {wifi?.ssid || "Local Host"}
              </text>

              {/* Observed Neighbor Nodes */}
              {realWifiDevices.slice(0, 6).map((d, idx, arr) => {
                const count = Math.max(1, arr.length);
                const y = count === 1 ? 110 : 32 + (idx * 156) / (count - 1);
                const col = d.status === "online" ? "#10B981" : d.status === "stale" ? "#F59E0B" : "#F43F5E";
                return (
                  <g key={d.id}>
                    <line x1="228" y1="110" x2="318" y2={y} stroke={col} strokeWidth="1.5" strokeOpacity="0.7" />
                    <circle cx="332" cy={y} r="13" fill="rgba(100,116,139,0.12)" stroke={col} strokeWidth="2" />
                    <text x="352" y={y + 3} fontSize="9" fill="currentColor" fontFamily="monospace">
                      {(d.hostname || d.ip_address || d.mac_address).slice(0, 16)}
                    </text>
                  </g>
                );
              })}
            </svg>
            <p className="mt-2 text-[10px] text-muted">
              {summary?.disclaimer || "Reflects local neighbor-table observations only, not complete router client inventory."}
            </p>
          </CardContent>
        </Card>

        {/* Historical Bandwidth & Gateway Charts */}
        <Card className="xl:col-span-7">
          <CardHeader className="py-2.5 px-4 border-b border-border flex flex-row items-center justify-between">
            <CardTitle className="text-sm">Local Interface Bandwidth &amp; Gateway Latency</CardTitle>
            <span className="text-[10px] text-muted">Local interface only (not total router BW)</span>
          </CardHeader>
          <CardContent className="p-4 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <div className="font-medium text-ink mb-2">Download / Upload (kbps)</div>
              {downSeries.length === 0 && upSeries.length === 0 ? (
                <p className="text-muted py-6 text-center border border-dashed border-border rounded-lg">
                  Waiting for 2+ collection cycles to compute delta rate.
                </p>
              ) : (
                <div className="flex h-28 items-end gap-1 border border-border rounded-lg p-2">
                  {downSeries.map((pt, i) => (
                    <div key={pt.recorded_at + i} className="flex-1 flex flex-col justify-end gap-0.5 h-full" title={`${pt.metric_value.toFixed(1)} kbps`}>
                      <div className="w-full bg-primary/80 rounded-t" style={{ height: `${Math.max(4, (pt.metric_value / maxBw) * 85)}%` }} />
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <div className="font-medium text-ink mb-2">Gateway Latency (ms) &amp; Signal</div>
              {latencySeries.length === 0 ? (
                <p className="text-muted py-6 text-center border border-dashed border-border rounded-lg">
                  No gateway latency samples recorded yet.
                </p>
              ) : (
                <div className="flex h-28 items-end gap-1 border border-border rounded-lg p-2">
                  {latencySeries.map((pt, i) => (
                    <div key={pt.recorded_at + i} className="flex-1 flex flex-col justify-end h-full" title={`${pt.metric_value.toFixed(1)} ms`}>
                      <div className="w-full bg-emerald-500/80 rounded-t" style={{ height: `${Math.max(6, (pt.metric_value / maxLat) * 85)}%` }} />
                    </div>
                  ))}
                </div>
              )}
              {signalSeries.length > 0 && (
                <div className="mt-1.5 text-[10px] text-muted">
                  Signal range: {Math.min(...signalSeries.map((s) => s.metric_value))} to {Math.max(...signalSeries.map((s) => s.metric_value))} dBm ({signalSeries.length} samples)
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Router Capabilities Notice */}
      <div className="flex flex-wrap items-center gap-2 text-[11px]">
        <span className="rounded-full border border-border bg-surface px-2.5 py-1">
          <Radio className="inline h-3 w-3 mr-1 text-emerald-500" />
          Neighbor Table: <strong>Supported</strong>
        </span>
        <span className="rounded-full border border-border bg-surface px-2.5 py-1">
          Local Interface BW: <strong>Supported</strong>
        </span>
        <span className="rounded-full border border-border bg-surface px-2.5 py-1 text-muted">
          SNMPv3 Router Polling: <strong>Not configured</strong>
        </span>
        <span className="rounded-full border border-border bg-surface px-2.5 py-1 text-muted">
          Total Router BW: <strong>Unavailable</strong>
        </span>
      </div>

      {/* Device Inventory Table */}
      {!loading && devices.length === 0 ? (
        <EmptyState
          icon={<Wifi className="h-6 w-6" />}
          title="No network devices observed in current filter"
          description="Register a router/network asset in Integrations and run the wlan0 collector. No simulated devices are shown in Live mode."
        />
      ) : (
        <Card className="overflow-x-auto">
          <CardHeader className="py-2.5 px-4 border-b border-border flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-sm">Observed Devices ({filteredDevices.length})</CardTitle>
            <div className="flex items-center gap-2">
              <input
                type="text"
                aria-label="Search network devices"
                placeholder="Search IP, MAC, or label..."
                value={deviceQuery}
                onChange={(e) => setDeviceQuery(e.target.value)}
                className="rounded border border-border bg-surface px-2.5 py-1 text-xs w-48"
              />
              <span className="text-[11px] text-muted hidden sm:inline">IPv4 &amp; IPv6 deduplicated per MAC</span>
            </div>
          </CardHeader>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-left uppercase text-[10px] text-muted">
                <th className="px-4 py-2.5">Device / Label</th>
                <th className="px-4 py-2.5">IP Address</th>
                <th className="px-4 py-2.5">MAC</th>
                <th className="px-4 py-2.5">Interface</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Trust</th>
                <th className="px-4 py-2.5">First / Last Seen</th>
                {isAdmin && <th className="px-4 py-2.5">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {filteredDevices.map((d) => (
                <tr key={d.id} className="border-b border-border/60 last:border-0">
                  <td className="px-4 py-2.5 font-medium text-ink">
                    {editingId === d.id ? (
                      <div className="flex items-center gap-1">
                        <input
                          className="rounded border border-border bg-surface px-2 py-1 text-xs w-32"
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          placeholder="Device name"
                        />
                        <Button variant="primary" size="sm" onClick={() => void handleRenameSave(d.id)}>Save</Button>
                      </div>
                    ) : (
                      <span>{d.hostname || "Unlabeled device"}</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono">
                    {d.ip_address || "N/A"}
                    {(d.ipv6_addresses?.length || 0) > 0 && (
                      <span className="ml-1.5 rounded bg-slate-500/15 px-1.5 py-0.5 text-[9px] text-muted">
                        +{d.ipv6_addresses?.length} IPv6
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-muted">{d.mac_address}</td>
                  <td className="px-4 py-2.5 font-mono">
                    {d.interface || "unknown"}
                    {d.is_virtual && (
                      <span className="ml-1 rounded bg-slate-500/15 px-1 text-[9px] text-muted">virtual</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5">
                    <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${statusPillClass(d.status)}`}>
                      {d.status}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">{d.is_known ? "Known" : "New / Unreviewed"}</td>
                  <td className="px-4 py-2.5 text-[10px] text-muted">
                    <div>{new Date(d.first_seen_at).toLocaleTimeString()}</div>
                    <div>{new Date(d.last_seen_at).toLocaleTimeString()}</div>
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setEditingId(d.id);
                            setEditName(d.hostname || "");
                          }}
                          aria-label="Rename device"
                        >
                          <Edit3 className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="sm" onClick={() => void handleToggleTrust(d)}>
                          <Check className="h-3.5 w-3.5 mr-0.5" />
                          {d.is_known ? "Unmark" : "Trust"}
                        </Button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
