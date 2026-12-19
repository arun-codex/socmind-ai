"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Bookmark,
  Check,
  Copy,
  Download,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Radio,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { LiveEventItem, MonitoringStats } from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useLiveTimeline } from "@/components/infra/use-live-timeline";
import { canReadLiveInfra, matchesOutcome, monitorCsv, type MonitorRow } from "@/lib/classic-infra";
import { useSocStore } from "@/store/use-soc-store";
import { useTheme } from "@/components/theme-provider";
import { ActivityChart } from "@/components/charts/activity-chart";
import { SeverityDonut } from "@/components/charts/severity-donut";
import { AnimatedCounter } from "@/components/ui/animated-counter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/ui/toast";

const TIME_RANGES = ["1m", "5m", "15m", "30m", "1h", "6h", "24h", "7d"] as const;

export default function MonitoringPage() {
  const { notify } = useToast();
  const { resolved } = useTheme();
  const {
    dataMode,
    streamPaused,
    setStreamPaused,
    autoScroll,
    setAutoScroll,
    liveEvents,
    pushLiveEvent,
    setLiveEvents,
    openCopilot,
  } = useSocStore();

  const [range, setRange] = useState<string>("1h");
  const [stats, setStats] = useState<MonitoringStats | null>(null);
  const [connStatus, setConnStatus] = useState<"connecting" | "connected" | "reconnecting" | "catching_up" | "offline">("connecting");
  const [pendingWhilePaused, setPendingWhilePaused] = useState(0);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [isBrowserOffline, setIsBrowserOffline] = useState(false);
  const [search, setSearch] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState<"" | "failure" | "success">("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [showCols, setShowCols] = useState({ protocol: true, country: true });
  const [fullscreen, setFullscreen] = useState(false);
  const [savedFilters, setSavedFilters] = useState<Array<{ id: string; name: string; filter_json: Record<string, unknown> }>>([]);
  const [newFilterName, setNewFilterName] = useState("");

  const { session } = useAuth();
  const canInspect = dataMode === "live" && canReadLiveInfra(session?.user.role);
  const infraSelected = canInspect && categoryFilter === "infrastructure";
  const timeline = useLiveTimeline(infraSelected ? session?.user.id : undefined, streamPaused);

  useEffect(() => {
    if (!canInspect && categoryFilter === "infrastructure") setCategoryFilter("");
    setExpandedId(null);
  }, [canInspect, categoryFilter, dataMode]);

  const loadSnapshot = useCallback(async () => {
    try {
      const [st, evs, sf] = await Promise.all([
        api.getMonitoringStats({ data_mode: dataMode, range }),
        api.listMonitoringEvents({ data_mode: dataMode, limit: 100 }),
        api.listSavedFilters("monitoring").catch(() => ({ items: [] })),
      ]);
      if (useSocStore.getState().dataMode !== dataMode) return;
      setStats(st);
      setLiveEvents(evs.items);
      setSavedFilters(sf.items);
      setLastUpdatedAt(new Date());
      setPendingWhilePaused(0);
    } catch {
      // ignore transient poll error
    }
  }, [dataMode, range, setLiveEvents]);

  useEffect(() => {
    const syncOnline = () => {
      const offline = !navigator.onLine;
      setIsBrowserOffline(offline);
      if (offline) setConnStatus("offline");
    };
    syncOnline();
    window.addEventListener("online", syncOnline);
    window.addEventListener("offline", syncOnline);
    return () => {
      window.removeEventListener("online", syncOnline);
      window.removeEventListener("offline", syncOnline);
    };
  }, []);

  useEffect(() => {
    setStats(null);
    void loadSnapshot();
  }, [loadSnapshot]);

  // SSE stream with exponential backoff reconnection & bounded buffer
  useEffect(() => {
    let es: EventSource | null = null;
    let retryMs = 1000;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let stopped = false;

    const connect = () => {
      if (stopped) return;
      setConnStatus("connecting");
      es = new EventSource(`/api/v1/stream/events?data_mode=${dataMode}`, { withCredentials: true });
      es.addEventListener("connected", () => {
        setConnStatus("connected");
        retryMs = 1000;
      });
      es.addEventListener("resync", () => {
        setConnStatus("catching_up");
        void loadSnapshot().finally(() => {
          if (!stopped && navigator.onLine) setConnStatus("connected");
        });
      });
      es.addEventListener("security_event", (evt) => {
        if (useSocStore.getState().streamPaused) {
          setPendingWhilePaused((c) => c + 1);
          return;
        }
        try {
          const parsed = JSON.parse((evt as MessageEvent).data) as LiveEventItem;
          if (stopped || parsed.data_mode !== useSocStore.getState().dataMode) return;
          pushLiveEvent(parsed);
          setLastUpdatedAt(new Date());
        } catch {
          // ignore malformed event frame
        }
      });
      es.addEventListener("session_closed", () => {
        stopped = true;
        es?.close();
        setConnStatus("reconnecting");
      });
      es.onerror = () => {
        es?.close();
        if (stopped) return;
        setConnStatus("reconnecting");
        timer = setTimeout(connect, retryMs);
        retryMs = Math.min(16_000, retryMs * 2);
      };
    };

    connect();
    const statsPoll = setInterval(() => {
      if (!useSocStore.getState().streamPaused) {
        api.getMonitoringStats({ data_mode: dataMode, range }).then((result) => {
          if (!stopped && useSocStore.getState().dataMode === dataMode) setStats(result);
        }).catch(() => {});
      }
    }, 5000);

    return () => {
      stopped = true;
      es?.close();
      if (timer) clearTimeout(timer);
      clearInterval(statsPoll);
    };
  }, [dataMode, range, pushLiveEvent, loadSnapshot]);

  const buffer: MonitorRow[] = infraSelected ? timeline.rows : liveEvents;
  const filteredEvents = buffer.filter((ev) => {
    if (ev.data_mode !== dataMode || !matchesOutcome(ev, outcomeFilter)) return false;
    if (!infraSelected && categoryFilter && ev.category !== categoryFilter) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      const hay = `${ev.event_ref} ${ev.source_ip} ${ev.user_ref} ${ev.asset_ref} ${ev.category} ${ev.action} ${ev.source_name || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const handleSaveFilter = async () => {
    if (!newFilterName.trim()) return;
    const saved = await api.createSavedFilter({
      scope: "monitoring",
      name: newFilterName.trim(),
      filter_json: { search, outcomeFilter, categoryFilter },
    });
    setSavedFilters((prev) => [saved, ...prev]);
    setNewFilterName("");
    notify("Filter preset saved");
  };

  const handleExportCsv = () => {
    const blob = new Blob([monitorCsv(filteredEvents)], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `socmind-live-${dataMode}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  const k = stats?.kpis;
  const barColor = resolved === "dark" ? "#6d9fff" : "#2563eb";
  const gridColor = resolved === "dark" ? "#263244" : "#e4e7ec";
  const axisColor = resolved === "dark" ? "#94a3b8" : "#667085";

  return (
    <div className={fullscreen ? "fixed inset-0 z-50 bg-bg overflow-y-auto p-4 sm:p-6 space-y-5" : "space-y-5"}>
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-[1.6rem] sm:text-[1.9rem] font-semibold tracking-[-0.04em] text-ink">
              Real-time monitoring
            </h1>
            <span
              role="status"
              aria-live="polite"
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[0.75rem] font-semibold border ${
                isBrowserOffline || connStatus === "offline"
                  ? "bg-danger/10 text-danger border-danger/30"
                  : streamPaused
                    ? "bg-soft text-secondary border-border"
                    : connStatus === "connected"
                      ? "bg-success/10 text-success border-success/30"
                      : "bg-amber/10 text-amber border-amber/30"
              }`}
            >
              <Radio className="h-3 w-3" />
              {isBrowserOffline || connStatus === "offline"
                ? "Offline"
                : streamPaused
                  ? `Paused${pendingWhilePaused > 0 ? ` (+${pendingWhilePaused} new)` : ""}`
                  : `SSE: ${titleCase(connStatus.replace("_", " "))}`}
            </span>
            <span className="px-2.5 py-0.5 rounded-full text-[0.75rem] font-semibold bg-soft border border-border text-secondary">
              {dataMode === "demo" ? "Demo Mode (Simulated)" : "Live Mode"}
            </span>
            {lastUpdatedAt && (
              <span className="text-[0.74rem] text-muted tabular-nums">
                Updated {lastUpdatedAt.toISOString().slice(11, 19)} UTC
              </span>
            )}
          </div>
          <p className="text-[0.86rem] text-muted mt-1">
            Streaming event pipeline, bounded browser buffer (200 rows), and continuous correlation metrics.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Monitoring time range"
            value={range}
            onChange={(e) => setRange(e.target.value)}
            className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
          >
            {TIME_RANGES.map((r) => (
              <option key={r} value={r}>
                Last {r}
              </option>
            ))}
          </select>

          <Button
            variant={streamPaused ? "primary" : "default"}
            size="sm"
            onClick={() => {
              const resuming = streamPaused;
              setStreamPaused(!streamPaused);
              if (resuming) void loadSnapshot();
            }}
          >
            {streamPaused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {streamPaused ? "Resume display" : "Pause display"}
          </Button>

          <Button
            variant="default"
            size="sm"
            onClick={() => openCopilot({ type: "dashboard", label: "Live Monitoring", initialPrompt: "What happened in the last 15 minutes?" })}
          >
            <Sparkles className="h-3.5 w-3.5 text-primary" />
            AI summary
          </Button>

          <Button variant="ghost" size="icon" title="Toggle fullscreen" onClick={() => setFullscreen((f) => !f)}>
            {fullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
          </Button>
        </div>
      </div>

      {/* 10 KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
        {[
          ["Events / sec", k?.events_per_second ?? 0, 2, ""],
          ["Last 1 min", k?.events_last_1m ?? 0, 0, ""],
          ["Last 1 hour", k?.events_last_1h ?? 0, 0, ""],
          ["Events today", k?.events_today ?? 0, 0, ""],
          ["Active alerts", k?.active_alerts ?? 0, 0, ""],
          ["Critical alerts", k?.critical_alerts ?? 0, 0, ""],
          ["Active incidents", k?.active_incidents ?? 0, 0, ""],
          ["Connected sources", k?.connected_sources ?? 0, 0, ` / ${k?.total_sources ?? 0}`],
          ["Failed ingestion", k?.failed_ingestion ?? 0, 0, ""],
          ["Avg latency", k?.avg_latency_ms ?? 0, 1, " ms"],
        ].map(([label, val, dec, suffix]) => (
          <Card key={String(label)} className="p-3.5 space-y-1">
            <div className="text-[0.76rem] font-medium text-muted">{label}</div>
            <div className="text-[1.45rem] font-semibold tracking-[-0.03em] text-ink">
              <AnimatedCounter value={Number(val)} decimals={Number(dec)} suffix={String(suffix)} />
            </div>
          </Card>
        ))}
      </div>

      {/* Interactive Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          <ActivityChart title="Event volume & auth outcomes" timeline={stats?.charts.timeline || []} />
        </div>
        <SeverityDonut
          totalAlerts={Object.values(stats?.charts.by_severity || {}).reduce((a, b) => a + b, 0)}
          bySeverity={stats?.charts.by_severity || {}}
          onSelectSeverity={() => {}}
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-[0.95rem]">Affected assets (failures)</CardTitle>
          </CardHeader>
          <CardContent className="h-[160px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.charts.by_asset || []} margin={{ top: 5, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke={gridColor} strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="asset_ref" tick={{ fill: axisColor, fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: axisColor, fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip />
                <Bar dataKey="failures" fill={barColor} radius={[5, 5, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-[0.95rem]">Rule activity</CardTitle>
          </CardHeader>
          <CardContent className="h-[160px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.charts.by_rule || []} margin={{ top: 5, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke={gridColor} strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="rule" tick={{ fill: axisColor, fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: axisColor, fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip />
                <Bar dataKey="count" fill="#F97316" radius={[5, 5, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="p-4 space-y-2">
          <div className="font-semibold text-[0.92rem] text-ink">Events by source</div>
          <div className="space-y-1.5 text-[0.82rem]">
            {(stats?.charts.by_source || []).slice(0, 5).map((s) => (
              <div key={s.name} className="flex justify-between gap-2">
                <span className="text-secondary truncate">{s.name}</span>
                <b className="text-ink tabular-nums">{s.count}</b>
              </div>
            ))}
            {(stats?.charts.by_source || []).length === 0 && <p className="text-muted">No source activity yet.</p>}
          </div>
        </Card>

        <Card className="p-4 space-y-2">
          <div className="font-semibold text-[0.92rem] text-ink">Events by category</div>
          <div className="space-y-1.5 text-[0.82rem]">
            {(stats?.charts.by_category || []).slice(0, 5).map((c) => (
              <div key={c.name} className="flex justify-between gap-2">
                <span className="text-secondary truncate">{titleCase(c.name)}</span>
                <b className="text-ink tabular-nums">{c.count}</b>
              </div>
            ))}
            {(stats?.charts.by_category || []).length === 0 && <p className="text-muted">No categories recorded.</p>}
          </div>
        </Card>
      </div>

      {/* Live Log Explorer */}
      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div className="flex items-center gap-2">
            <CardTitle>Live log explorer</CardTitle>
            <span className="text-[0.76rem] px-2 py-0.5 rounded-[6px] bg-soft border border-border text-muted tabular-nums">
              {filteredEvents.length} / 200 max buffered{infraSelected && !streamPaused ? ` · Infra: ${timeline.status}` : ""}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IP, user, asset, action…"
              className="min-h-[34px] rounded-[8px] border border-border bg-soft px-3 text-[0.82rem] w-48"
            />
            <select
              aria-label="Filter outcome"
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value as "" | "failure" | "success")}
              className="min-h-[34px] rounded-[8px] border border-border bg-surface px-2 text-[0.82rem]"
            >
              <option value="">All outcomes</option>
              <option value="failure">Failure</option>
              <option value="success">Success</option>
            </select>
            <select
              aria-label="Filter category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="min-h-[34px] rounded-[8px] border border-border bg-surface px-2 text-[0.82rem]"
            >
              <option value="">All categories</option>
              <option value="authentication">Authentication</option>
              <option value="linux_auth">Linux auth</option>
              <option value="web_access">Web access</option>
              <option value="firewall">Firewall</option>
              {canInspect && <option value="infrastructure">Infrastructure</option>}
            </select>
            <label className="inline-flex items-center gap-1.5 text-[0.8rem] text-secondary cursor-pointer px-2">
              <input
                type="checkbox"
                checked={autoScroll}
                onChange={(e) => setAutoScroll(e.target.checked)}
              />
              Auto-scroll
            </label>
            <Button variant="default" size="sm" onClick={() => setShowCols((c) => ({ ...c, country: !c.country }))}>
              Cols
            </Button>
            <Button variant="default" size="sm" onClick={handleExportCsv}>
              <Download className="h-3.5 w-3.5" />
              CSV
            </Button>
          </div>
        </CardHeader>

        {/* Saved Filters Bar */}
        <div className="px-5 pb-3 flex flex-wrap items-center gap-2 text-[0.78rem]">
          <div className="flex items-center gap-1.5">
            <input
              type="text"
              value={newFilterName}
              onChange={(e) => setNewFilterName(e.target.value)}
              placeholder="Save filter preset…"
              className="rounded-[7px] border border-border bg-soft px-2.5 py-1 text-[0.78rem] w-36"
            />
            <Button size="sm" variant="default" onClick={() => void handleSaveFilter()} disabled={!newFilterName.trim()}>
              <Bookmark className="h-3 w-3" /> Save
            </Button>
          </div>
          {savedFilters.map((sf) => (
            <div key={sf.id} className="inline-flex items-center gap-1 rounded-[7px] bg-tint text-primary px-2 py-1 font-medium">
              <button
                type="button"
                onClick={() => {
                  setSearch(String(sf.filter_json.search || ""));
                  setOutcomeFilter((sf.filter_json.outcomeFilter as "" | "failure" | "success") || "");
                  setCategoryFilter(String(sf.filter_json.categoryFilter || ""));
                }}
              >
                {sf.name}
              </button>
              <button
                type="button"
                aria-label="Delete saved filter"
                onClick={async () => {
                  await api.deleteSavedFilter(sf.id);
                  setSavedFilters((prev) => prev.filter((x) => x.id !== sf.id));
                }}
              >
                <Trash2 className="h-3 w-3 opacity-70 hover:opacity-100" />
              </button>
            </div>
          ))}
        </div>

        <div className="overflow-x-auto max-h-[480px] overflow-y-auto border-t border-border">
          <table className="w-full border-collapse text-left text-[0.83rem] text-secondary">
            <thead className="sticky top-0 bg-soft z-10 text-[0.75rem] font-semibold text-muted border-b border-border">
              <tr>
                <th className="py-2.5 pl-4 pr-2">UTC Time</th>
                <th className="py-2.5 px-2">Severity</th>
                <th className="py-2.5 px-2">Category</th>
                <th className="py-2.5 px-2">Source</th>
                <th className="py-2.5 px-2">Source IP</th>
                <th className="py-2.5 px-2">Asset</th>
                <th className="py-2.5 px-2">Account</th>
                <th className="py-2.5 px-2">Action</th>
                <th className="py-2.5 px-2">Outcome</th>
                {showCols.country && <th className="py-2.5 pr-4 px-2">CC</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={10} className="py-10 text-center text-muted">
                    {infraSelected ? timeline.empty
                      : "No matching events in buffer. Start the Demo Simulator or ingest events to watch the live stream."}
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev) => (
                  <React.Fragment key={ev.id}>
                    <tr
                      data-event-ref={ev.event_ref}
                      onClick={() => setExpandedId(expandedId === ev.id ? null : ev.id)}
                      className="hover:bg-pale cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 pl-4 pr-2 tabular-nums whitespace-nowrap">{formatUtcTime(ev.occurred_at)}</td>
                      <td className="py-2.5 px-2 font-medium">{titleCase(ev.severity)}</td>
                      <td className="py-2.5 px-2">{ev.category}</td>
                      <td className="py-2.5 px-2 truncate max-w-[140px]">{ev.source_name || "Import"}</td>
                      <td className="py-2.5 px-2 tabular-nums font-medium text-ink">{ev.source_ip || "—"}</td>
                      <td className="py-2.5 px-2">{ev.asset_ref}</td>
                      <td className="py-2.5 px-2">{ev.user_ref || "—"}</td>
                      <td className="py-2.5 px-2">{ev.action}</td>
                      <td className="py-2.5 px-2">
                        {"observation" in ev ? (
                          <span className={ev.outcome === "down" ? "text-danger font-semibold" : "font-semibold"}>
                            {titleCase(ev.outcome)}
                          </span>
                        ) : (
                          <span className={`inline-flex items-center gap-1 font-semibold ${ev.outcome === "failure" ? "text-danger" : "text-success"}`}>
                            {ev.outcome === "failure" ? <X className="h-3.5 w-3.5" /> : <Check className="h-3.5 w-3.5" />}
                            {titleCase(ev.outcome)}
                          </span>
                        )}
                      </td>
                      {showCols.country && <td className="py-2.5 pr-4 px-2">{ev.country_code || "—"}</td>}
                    </tr>
                    {expandedId === ev.id && (
                      <tr className="bg-soft/70">
                        <td colSpan={10} className="px-4 py-3 text-[0.8rem]">
                          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                            <span className="font-semibold text-ink">
                              Event {ev.event_ref} · Mode: {ev.data_mode.toUpperCase()}
                            </span>
                            <div className="flex gap-2">
                              <Button
                                size="sm"
                                variant="default"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void navigator.clipboard.writeText(JSON.stringify(ev, null, 2));
                                  notify("Sanitized event JSON copied");
                                }}
                              >
                                <Copy className="h-3 w-3" /> Copy JSON
                              </Button>
                              <Link
                                href={"detailUrl" in ev ? ev.detailUrl : "/alerts"}
                                className="inline-flex items-center px-2.5 py-1 rounded-[7px] bg-tint text-primary font-semibold"
                              >
                                {"detailUrl" in ev ? "View details" : "View alerts"}
                              </Link>
                            </div>
                          </div>
                          <pre className="overflow-x-auto text-[0.76rem] text-secondary">{JSON.stringify(ev, null, 2)}</pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
