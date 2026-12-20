"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Compass,
  Flame,
  Info,
  Layers,
  MapPin,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Target,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { SeverityLevel, ThreatMapData, ThreatMapFeedItem } from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useSocStore } from "@/store/use-soc-store";
import { useTheme } from "@/components/theme-provider";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { WorldThreatMap } from "@/components/features/world-threat-map";
import { AnimatedCounter } from "@/components/ui/animated-counter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const CATEGORY_LABELS: Record<string, string> = {
  ssh_brute_force: "SSH Brute Force",
  password_spray: "Password Spray",
  suspicious_auth: "Suspicious Auth",
  firewall_block: "Firewall Block",
  web_suspicious: "Suspicious Web",
  detection_rule: "Detection Rule",
};

type TimeRangeKey = "15m" | "1h" | "24h" | "7d" | "all";

function rangeToFromIso(range: TimeRangeKey): string | undefined {
  if (range === "all") return undefined;
  const ms: Record<Exclude<TimeRangeKey, "all">, number> = {
    "15m": 15 * 60_000,
    "1h": 60 * 60_000,
    "24h": 24 * 60 * 60_000,
    "7d": 7 * 24 * 60 * 60_000,
  };
  return new Date(Date.now() - ms[range]).toISOString();
}

function SeverityIcon({ severity }: { severity: SeverityLevel }) {
  if (severity === "critical") return <AlertOctagon className="h-3.5 w-3.5 text-rose-500" />;
  if (severity === "high") return <AlertTriangle className="h-3.5 w-3.5 text-orange-500" />;
  if (severity === "medium") return <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />;
  if (severity === "low") return <Info className="h-3.5 w-3.5 text-blue-500" />;
  return <Info className="h-3.5 w-3.5 text-slate-500" />;
}

function buildEmpty(): null {
  return null;
}

export default function ThreatMapPage() {
  const { resolved } = useTheme();
  const { dataMode, openCopilot } = useSocStore();

  const [data, setData] = useState<ThreatMapData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [timeRange, setTimeRange] = useState<TimeRangeKey>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [regionFilter, setRegionFilter] = useState<string>("");
  const [countryFilter, setCountryFilter] = useState<string>("");
  const [assetFilter, setAssetFilter] = useState<string>("");
  const [sourceIpQuery, setSourceIpQuery] = useState<string>("");

  const [visualMode, setVisualMode] = useState<"standard" | "soc">("soc");
  const [showHeatmap, setShowHeatmap] = useState(false);
  const [showArcs, setShowArcs] = useState(true);
  const [liveRefresh, setLiveRefresh] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [playbackPct, setPlaybackPct] = useState(100);
  const [playingBack, setPlayingBack] = useState(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<number>(1);
  const [selectedThreat, setSelectedThreat] = useState<ThreatMapFeedItem | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [resetToken, setResetToken] = useState(0);
  const reqIdRef = useRef(0);
  void buildEmpty;

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  const loadMap = useCallback(async () => {
    const myId = ++reqIdRef.current;
    try {
      const res = await api.getThreatMap({
        data_mode: dataMode,
        severity: severityFilter || undefined,
        category: categoryFilter || undefined,
        region: regionFilter || undefined,
        country: countryFilter || undefined,
        asset: assetFilter || undefined,
        source_ip: sourceIpQuery.trim() || undefined,
        from: rangeToFromIso(timeRange),
      });
      if (myId !== reqIdRef.current) return;
      setData(res);
      setError(null);
    } catch (err) {
      if (myId !== reqIdRef.current) return;
      setError(err instanceof Error ? err.message : "Failed to load threat map telemetry.");
    } finally {
      if (myId === reqIdRef.current) setLoading(false);
    }
  }, [assetFilter, categoryFilter, countryFilter, dataMode, regionFilter, severityFilter, sourceIpQuery, timeRange]);

  useEffect(() => {
    setLoading(true);
    void loadMap();
  }, [loadMap]);

  // Authenticated SSE trigger with 5s polling fallback
  const stream = useInfraStream(() => {
    if (liveRefresh) void loadMap();
  });

  useEffect(() => {
    if (!liveRefresh) return;
    const id = window.setInterval(() => void loadMap(), 5000);
    return () => window.clearInterval(id);
  }, [liveRefresh, loadMap]);

  // Historical playback scrub timer with speed control
  useEffect(() => {
    if (!playingBack) return;
    const intervalMs = Math.max(180, Math.round(800 / playbackSpeed));
    const id = window.setInterval(() => {
      setPlaybackPct((prev) => {
        if (prev >= 100) {
          setPlayingBack(false);
          return 100;
        }
        return Math.min(100, prev + 5);
      });
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [playingBack, playbackSpeed]);

  const combinedFeed = useMemo<ThreatMapFeedItem[]>(() => {
    const located = data?.markers || [];
    const unlocated = data?.unlocated_feed || [];
    const seen = new Set<string>();
    const out: ThreatMapFeedItem[] = [];
    for (const item of [...located, ...unlocated]) {
      if (seen.has(item.alert_id)) continue;
      seen.add(item.alert_id);
      out.push(item);
    }
    return out.sort((a, b) => b.window_start.localeCompare(a.window_start));
  }, [data?.markers, data?.unlocated_feed]);

  const visibleMarkers = useMemo(() => {
    const all = data?.markers || [];
    if (playbackPct >= 100 || all.length === 0) return all;
    const sorted = [...all].sort((a, b) => a.window_start.localeCompare(b.window_start));
    const take = Math.max(1, Math.ceil((sorted.length * playbackPct) / 100));
    return sorted.slice(0, take);
  }, [data?.markers, playbackPct]);

  const visibleArcs = useMemo(() => {
    if (!showArcs || !data?.arcs) return [];
    const markerIds = new Set(visibleMarkers.map((m) => m.alert_id));
    return data.arcs.filter((a) => markerIds.has(a.id));
  }, [data?.arcs, showArcs, visibleMarkers]);

  const resetFilters = () => {
    setTimeRange("all");
    setSeverityFilter("");
    setCategoryFilter("");
    setRegionFilter("");
    setCountryFilter("");
    setAssetFilter("");
    setSourceIpQuery("");
    setPlaybackPct(100);
    setPlayingBack(false);
  };

  const summary = data?.summary || {
    total_alerts: 0,
    geolocated_alerts: 0,
    countries_represented: 0,
    critical_threats: 0,
    high_threats: 0,
    active_critical_alerts: 0,
    unique_source_ips: 0,
    monitored_assets: 0,
    unlocated_events: 0,
  };

  const maxHistory = Math.max(1, ...(data?.history || []).map((h) => h.count));

  return (
    <div className={fullscreen ? "fixed inset-0 z-50 overflow-y-auto bg-[var(--bg)] p-4 sm:p-6" : "space-y-5"}>
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-lg font-semibold text-[var(--ink)]">Live Threat Intelligence Map</h1>
            <span
              className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                dataMode === "demo"
                  ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                  : "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
              }`}
            >
              {dataMode === "demo" ? "Demo Mode · Simulated Geo" : "Live Mode · Approximate GeoIP"}
            </span>
            <span className="rounded-full border border-[var(--border)] px-2 py-0.5 text-[11px] text-[var(--muted)]">
              Stream: <strong className={stream.status === "connected" ? "text-emerald-500" : "text-amber-500"}>{stream.status}</strong>
            </span>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {dataMode === "demo"
              ? "Synthetic demonstration alerts mapped from RFC 5737 test ranges. Not live attacker traffic."
              : "IP geolocation is approximate and does not establish attacker identity or physical location. Private IPs and ordinary metrics are excluded from trajectories."}
            {data?.updated_at && ` · Updated ${new Date(data.updated_at).toLocaleTimeString()}`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center rounded-lg border border-[var(--border)] bg-[var(--surface)] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setVisualMode("soc")}
              className={`rounded-md px-2.5 py-1 transition ${
                visualMode === "soc" ? "bg-[var(--primary)] text-white" : "text-[var(--muted)]"
              }`}
            >
              SOC Operations
            </button>
            <button
              type="button"
              onClick={() => setVisualMode("standard")}
              className={`rounded-md px-2.5 py-1 transition ${
                visualMode === "standard" ? "bg-[var(--primary)] text-white" : "text-[var(--muted)]"
              }`}
            >
              Standard Geo
            </button>
          </div>

          <Button variant={showHeatmap ? "primary" : "default"} size="sm" onClick={() => setShowHeatmap((v) => !v)}>
            <Flame className="h-3.5 w-3.5" />
            Heatmap
          </Button>
          <Button variant={showArcs ? "primary" : "default"} size="sm" onClick={() => setShowArcs((v) => !v)}>
            <Compass className="h-3.5 w-3.5" />
            Arcs
          </Button>
          <Button variant="default" size="sm" onClick={() => setLiveRefresh((v) => !v)}>
            {liveRefresh ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {liveRefresh ? "Live On" : "Paused"}
          </Button>
          <Button
            variant="default"
            size="sm"
            aria-label="Reset map view"
            onClick={() => setResetToken((t) => t + 1)}
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </Button>
          <Button variant="default" size="sm" aria-label="Refresh threat map" onClick={() => void loadMap()}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
          <Button variant="default" size="sm" onClick={() => setFullscreen((v) => !v)} aria-label="Toggle fullscreen map">
            {fullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-500">
          {error}
        </div>
      )}

      {/* 6 Authoritative KPI Cards */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] text-[var(--muted)]">Total Observed Events</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.total_alerts ?? summary.geolocated_alerts + summary.unlocated_events} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] text-[var(--muted)]">Critical Threats</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-rose-500">
              <AnimatedCounter value={summary.critical_threats ?? summary.active_critical_alerts} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] text-[var(--muted)]">High-Severity Threats</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-orange-500">
              <AnimatedCounter value={summary.high_threats ?? data?.by_severity?.high ?? 0} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] text-[var(--muted)]">Unique Source IPs</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.unique_source_ips} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] text-[var(--muted)]">Source Countries</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.countries_represented} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-[11px] text-[var(--muted)]">Monitored Assets</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.monitored_assets ?? data?.by_asset?.length ?? 0} />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Filters & Playback Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter time range"
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value as TimeRangeKey)}
              className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
            >
              <option value="all">All time</option>
              <option value="15m">Last 15 min</option>
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
            </select>
            <select
              aria-label="Filter severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
            <select
              aria-label="Filter category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
            >
              <option value="">All categories</option>
              {Object.entries(CATEGORY_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter region"
              value={regionFilter}
              onChange={(e) => setRegionFilter(e.target.value)}
              className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
            >
              <option value="">All regions</option>
              <option value="NA">North America</option>
              <option value="EU">Europe</option>
              <option value="APAC">Asia-Pacific</option>
              <option value="SA">South America</option>
            </select>
            <input
              type="text"
              aria-label="Filter country code"
              placeholder="Country (e.g. DE)"
              value={countryFilter}
              onChange={(e) => setCountryFilter(e.target.value.toUpperCase().slice(0, 2))}
              className="w-28 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
            />
            <input
              type="text"
              aria-label="Filter destination asset"
              placeholder="Asset"
              value={assetFilter}
              onChange={(e) => setAssetFilter(e.target.value)}
              className="w-28 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)]"
            />
            <div className="relative">
              <Search className="pointer-events-none absolute left-2 top-2 h-3 w-3 text-[var(--muted)]" />
              <input
                type="text"
                aria-label="Search source IP"
                placeholder="Source IP..."
                value={sourceIpQuery}
                onChange={(e) => setSourceIpQuery(e.target.value)}
                className="w-32 rounded-lg border border-[var(--border)] bg-[var(--surface)] py-1.5 pl-6 pr-2 text-xs text-[var(--ink)]"
              />
            </div>
            <Button variant="ghost" size="sm" onClick={resetFilters}>
              Reset
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-[var(--muted)]">Playback:</span>
            <input
              type="range"
              min={5}
              max={100}
              step={5}
              value={playbackPct}
              onChange={(e) => setPlaybackPct(Number(e.target.value))}
              aria-label="Historical playback scrubber"
              className="w-28 accent-[var(--primary)]"
            />
            <span className="w-9 tabular-nums text-[var(--ink)]">{playbackPct}%</span>
            <select
              aria-label="Playback speed"
              value={playbackSpeed}
              onChange={(e) => setPlaybackSpeed(Number(e.target.value))}
              className="rounded-md border border-[var(--border)] bg-[var(--surface)] px-1.5 py-1 text-[11px]"
            >
              <option value={0.5}>0.5x</option>
              <option value={1}>1x</option>
              <option value={2}>2x</option>
              <option value={4}>4x</option>
            </select>
            <Button
              variant="default"
              size="sm"
              onClick={() => {
                if (!playingBack && playbackPct >= 100) setPlaybackPct(5);
                setPlayingBack((v) => !v);
              }}
            >
              {playingBack ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {playingBack ? "Pause" : "Replay"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Main Map + Right Panels */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="relative overflow-hidden xl:col-span-8">
          <WorldThreatMap
            data={data}
            visibleMarkers={visibleMarkers}
            visibleArcs={visibleArcs}
            theme={resolved}
            visualMode={visualMode}
            showHeatmap={showHeatmap}
            showArcs={showArcs}
            reducedMotion={reducedMotion}
            loading={loading}
            heightClass="h-[430px] sm:h-[500px]"
            onSelectThreat={(item) => setSelectedThreat(item)}
            resetToken={resetToken}
          />
        </Card>

        <div className="space-y-4 xl:col-span-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <Layers className="h-4 w-4 text-[var(--primary)]" />
                Severity Distribution
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs">
              {(["critical", "high", "medium", "low", "informational"] as SeverityLevel[]).map((sev) => {
                const count = data?.by_severity?.[sev] || 0;
                return (
                  <div key={sev} className="flex items-center justify-between rounded-lg bg-[var(--elevated)] px-3 py-1.5">
                    <span className="flex items-center gap-2 font-medium text-[var(--ink)]">
                      <SeverityIcon severity={sev} />
                      {titleCase(sev)}
                    </span>
                    <span className="tabular-nums text-[var(--muted)]">{count}</span>
                  </div>
                );
              })}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <Target className="h-4 w-4 text-[var(--primary)]" />
                Threat Categories
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs">
              {(data?.by_category || []).length === 0 ? (
                <p className="text-[var(--muted)]">No categorized security events in current filter.</p>
              ) : (
                data?.by_category?.map((c) => (
                  <div key={c.category} className="flex items-center justify-between rounded-lg border border-[var(--border)] px-3 py-1.5">
                    <span className="text-[var(--ink)]">{CATEGORY_LABELS[c.category] || c.category}</span>
                    <span className="tabular-nums text-[var(--muted)]">{c.count}</span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <Activity className="h-4 w-4 text-[var(--primary)]" />
                Most Targeted Assets
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs">
              {(data?.by_asset || []).length === 0 ? (
                <p className="text-[var(--muted)]">No targeted assets in this mode.</p>
              ) : (
                data?.by_asset.slice(0, 6).map((a) => (
                  <div key={a.asset_ref} className="flex items-center justify-between rounded-lg border border-[var(--border)] px-3 py-1.5">
                    <span className="font-mono text-[var(--ink)]">{a.asset_ref}</span>
                    <span className="tabular-nums text-[var(--muted)]">{a.count}</span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Security Event History Mini Chart */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Security Event History</CardTitle>
        </CardHeader>
        <CardContent>
          {(data?.history || []).length === 0 ? (
            <p className="text-xs text-[var(--muted)]">
              No security event history recorded in {dataMode} mode for the selected filters.
            </p>
          ) : (
            <div className="flex h-20 items-end gap-1.5 overflow-x-auto pt-2">
              {data?.history?.map((h) => (
                <div key={h.bucket} className="flex min-w-[18px] flex-1 flex-col items-center gap-1" title={`${h.bucket}: ${h.count}`}>
                  <div
                    className="w-full rounded-t bg-[var(--primary)]/80"
                    style={{ height: `${Math.max(6, Math.round((h.count / maxHistory) * 56))}px` }}
                  />
                  <span className="text-[9px] text-[var(--muted)]">{h.bucket.slice(11, 16)}</span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Bottom Panels: Countries, Live Feed (incl. unlocated), Recent Critical */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Most Observed Countries</CardTitle>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            {(data?.countries || []).length === 0 ? (
              <p className="text-xs text-[var(--muted)]">No geolocated country statistics in current filter.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border)] text-[var(--muted)]">
                  <tr>
                    <th className="py-1.5 pr-2 font-medium">Country</th>
                    <th className="py-1.5 pr-2 font-medium">Alerts</th>
                    <th className="py-1.5 pr-2 font-medium">Crit</th>
                    <th className="py-1.5 font-medium">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {data?.countries.map((c) => (
                    <tr key={c.country_code}>
                      <td className="py-1.5 pr-2 font-medium text-[var(--ink)]">{c.country_name} ({c.country_code})</td>
                      <td className="py-1.5 pr-2 tabular-nums">{c.alerts}</td>
                      <td className="py-1.5 pr-2 tabular-nums text-rose-500">{c.critical}</td>
                      <td className="py-1.5 tabular-nums font-medium">{c.max_risk}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Live Security Event Feed ({combinedFeed.length})</CardTitle>
          </CardHeader>
          <CardContent className="max-h-72 space-y-2 overflow-y-auto text-xs">
            {combinedFeed.length === 0 ? (
              <p className="text-[var(--muted)]">
                No security events available in {dataMode} mode. Live mode never falls back to synthetic events.
              </p>
            ) : (
              combinedFeed.slice(0, 60).map((m) => (
                <button
                  key={m.alert_id}
                  type="button"
                  onClick={() => setSelectedThreat(m)}
                  className="flex w-full items-center justify-between rounded-lg border border-[var(--border)] px-3 py-2 text-left transition hover:bg-[var(--elevated)]"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <SeverityIcon severity={m.severity} />
                      <span className="truncate font-medium text-[var(--ink)]">
                        {m.city || m.country_name || m.country_code || "No Geo"} · {m.asset_ref}
                      </span>
                      {m.is_simulated && (
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600 dark:text-amber-300">
                          Sim
                        </span>
                      )}
                      {m.latitude == null && (
                        <span className="rounded bg-slate-500/15 px-1.5 py-0.5 text-[10px] text-[var(--muted)]">
                          No Geo
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--muted)]">
                      {m.source_ip} · {formatUtcTime(m.window_start)}
                    </div>
                  </div>
                  <span className="ml-2 shrink-0 rounded-full bg-[var(--elevated)] px-2 py-0.5 font-semibold tabular-nums">
                    {m.risk}
                  </span>
                </button>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Recent Critical Alerts</CardTitle>
          </CardHeader>
          <CardContent className="max-h-72 space-y-2 overflow-y-auto text-xs">
            {(data?.recent_critical || []).length === 0 ? (
              <p className="text-[var(--muted)]">No critical alerts in the selected filter window.</p>
            ) : (
              data?.recent_critical?.map((c) => (
                <button
                  key={c.alert_id}
                  type="button"
                  onClick={() => setSelectedThreat(c)}
                  className="flex w-full items-center justify-between rounded-lg border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-left transition hover:bg-rose-500/10"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-rose-500 truncate">{c.asset_ref} · {c.source_ip}</div>
                    <div className="text-[11px] text-[var(--muted)]">{formatUtcTime(c.window_start)}</div>
                  </div>
                  <span className="ml-2 font-bold text-rose-500 tabular-nums">{c.risk}</span>
                </button>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      {/* Investigation Slide-Over Drawer */}
      {selectedThreat && (
        <div
          className="fixed inset-y-0 right-0 z-50 w-full max-w-md overflow-y-auto border-l border-[var(--border)] bg-[var(--surface)] p-5 shadow-2xl"
          role="dialog"
          aria-label="Threat investigation drawer"
        >
          <div className="flex items-start justify-between gap-2 border-b border-[var(--border)] pb-3">
            <div>
              <div className="flex items-center gap-2">
                <MapPin className="h-4 w-4 text-[var(--primary)]" />
                <h2 className="text-sm font-semibold text-[var(--ink)]">Threat Investigation</h2>
              </div>
              <p className="mt-0.5 font-mono text-[11px] text-[var(--muted)]">{selectedThreat.alert_id}</p>
            </div>
            <button
              type="button"
              onClick={() => setSelectedThreat(null)}
              className="rounded-md p-1 text-[var(--muted)] hover:bg-[var(--elevated)]"
              aria-label="Close investigation drawer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-4 space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-lg bg-[var(--elevated)] p-2.5">
                <div className="text-[var(--muted)]">Severity & Risk</div>
                <div className="mt-1 flex items-center gap-1.5 font-semibold text-[var(--ink)]">
                  <SeverityIcon severity={selectedThreat.severity} />
                  {titleCase(selectedThreat.severity)} · {selectedThreat.risk}
                </div>
              </div>
              <div className="rounded-lg bg-[var(--elevated)] p-2.5">
                <div className="text-[var(--muted)]">Category</div>
                <div className="mt-1 font-medium text-[var(--ink)]">
                  {CATEGORY_LABELS[selectedThreat.category || "detection_rule"] || selectedThreat.category}
                </div>
              </div>
            </div>

            <div>
              <div className="text-[var(--muted)]">Timestamp</div>
              <div className="mt-0.5 font-mono text-[var(--ink)]">{formatUtcTime(selectedThreat.window_start)}</div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <div className="text-[var(--muted)]">Source IP</div>
                <div className="mt-0.5 font-mono text-[var(--ink)]">{selectedThreat.source_ip}</div>
              </div>
              <div>
                <div className="text-[var(--muted)]">Destination Asset</div>
                <div className="mt-0.5 font-mono text-[var(--ink)]">{selectedThreat.asset_ref}</div>
              </div>
            </div>

            <div>
              <div className="text-[var(--muted)]">Approximate Source Location</div>
              <div className="mt-0.5 font-medium text-[var(--ink)]">
                {[selectedThreat.city, selectedThreat.country_name].filter(Boolean).join(", ") || "Unavailable (private or unmapped IP)"}
              </div>
              <div className="mt-0.5 text-[11px] text-[var(--muted)]">
                Confidence: {selectedThreat.confidence || "unavailable"} · Provider: {selectedThreat.provider}
                {selectedThreat.is_simulated ? " (Synthetic Demo)" : ""}
              </div>
              <div className="mt-1 text-[10px] text-[var(--muted)]">
                IP geolocation is approximate and does not establish attacker identity or physical location.
              </div>
            </div>

            <div>
              <div className="text-[var(--muted)]">Detection Rules</div>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {selectedThreat.rule_ids.length > 0 ? (
                  selectedThreat.rule_ids.map((r) => (
                    <span key={r} className="rounded bg-[var(--elevated)] px-2 py-0.5 font-mono text-[11px]">
                      {r}
                    </span>
                  ))
                ) : (
                  <span className="text-[var(--muted)]">None</span>
                )}
              </div>
            </div>

            {selectedThreat.facts && Object.keys(selectedThreat.facts).length > 0 && (
              <div>
                <div className="text-[var(--muted)]">Sanitized Evidence</div>
                <pre className="mt-1 max-h-40 overflow-auto rounded-lg border border-[var(--border)] bg-[var(--elevated)] p-2 font-mono text-[10px]">
                  {JSON.stringify(selectedThreat.facts, null, 2)}
                </pre>
              </div>
            )}

            {selectedThreat.remediation && (
              <div className="rounded-lg border border-[var(--border)] p-3">
                <div className="font-semibold text-[var(--ink)]">Recommended Remediation</div>
                <p className="mt-1 text-[var(--muted)] leading-relaxed">{selectedThreat.remediation}</p>
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-2 border-t border-[var(--border)]">
              <Link href="/investigation"><Button variant="default" size="sm">Investigation</Button></Link>
              <Link href="/alerts"><Button variant="default" size="sm">Alerts</Button></Link>
              <Link href="/incidents"><Button variant="default" size="sm">Incidents</Button></Link>
              <Link href="/events"><Button variant="default" size="sm">Event Explorer</Button></Link>
              <Button
                variant="primary"
                size="sm"
                onClick={() =>
                  openCopilot({
                    type: "alert",
                    id: selectedThreat.alert_id,
                    label: `${selectedThreat.asset_ref} (${selectedThreat.source_ip})`,
                    initialPrompt: `Explain alert ${selectedThreat.alert_id} targeting ${selectedThreat.asset_ref} from ${selectedThreat.source_ip}.`,
                  })
                }
              >
                <Sparkles className="h-3.5 w-3.5" />
                Ask Copilot
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
