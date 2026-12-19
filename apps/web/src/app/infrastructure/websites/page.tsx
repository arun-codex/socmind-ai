"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Globe2, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import type { WebsiteItem } from "@/lib/types";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { MetricSeriesChart, type SeriesPoint } from "@/components/infra/metric-series-chart";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

function statusColor(status: WebsiteItem["status"]) {
  if (status === "online") return "bg-emerald-500/15 text-emerald-500 border-emerald-500/30";
  if (status === "degraded") return "bg-amber-500/15 text-amber-500 border-amber-500/30";
  if (status === "offline") return "bg-rose-500/15 text-rose-500 border-rose-500/30";
  return "bg-slate-500/15 text-muted border-border";
}

export default function WebsitesPage() {
  const { session } = useAuth();
  const { dataMode } = useSocStore();
  const isAdmin = session?.user.role === "admin";
  const canProbe = isAdmin || session?.user.role === "analyst";

  const [items, setItems] = useState<WebsiteItem[]>([]);
  const [latencyBySite, setLatencyBySite] = useState<Record<string, SeriesPoint[]>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listInfraWebsites(dataMode);
      setItems(res.items);
      const hist = await Promise.all(
        res.items.map(async (site) => {
          const chks = await api.listWebsiteChecks(site.id, 24);
          const pts: SeriesPoint[] = chks.items
            .filter((c) => c.response_time_ms !== null)
            .map((c) => ({ timestamp: c.checked_at, avg: c.response_time_ms ?? 0 }));
          return [site.id, pts] as const;
        })
      );
      setLatencyBySite(Object.fromEntries(hist));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load websites.");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const stream = useInfraStream(() => {
    void load();
  });

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !url.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await api.createInfraAsset({
        name: name.trim(),
        asset_type: "website",
        target: url.trim(),
        data_mode: dataMode,
      });
      setName("");
      setUrl("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add website.");
    } finally {
      setSaving(false);
    }
  };

  const handleProbe = async (id: string) => {
    setProbingId(id);
    setError(null);
    try {
      await api.runWebsiteCheck(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Probe failed.");
    } finally {
      setProbingId(null);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.deleteInfraAsset(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove website.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Globe2 className="h-5 w-5 text-primary" /> Websites
          </h1>
          <p className="text-sm text-muted">
            Real HTTP/HTTPS availability, latency, uptime, and TLS certificate monitoring ({dataMode} mode).
            Visitor analytics remain unavailable until a hosting integration is connected.
          </p>
        </div>
        <Button variant="default" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`h-4 w-4 mr-1.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-500 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {isAdmin && (
        <Card className="p-4">
          <form onSubmit={handleAdd} className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[180px]">
              <label className="block text-xs font-medium text-muted mb-1">Display Name</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. arunx.xyz"
                className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm"
                required
              />
            </div>
            <div className="flex-[2] min-w-[240px]">
              <label className="block text-xs font-medium text-muted mb-1">HTTPS URL</label>
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://arunx.xyz"
                type="url"
                className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm"
                required
              />
            </div>
            <Button type="submit" disabled={saving}>
              <Plus className="h-4 w-4 mr-1.5" /> {saving ? "Adding..." : "Add Website"}
            </Button>
          </form>
        </Card>
      )}

      {!loading && items.length === 0 ? (
        <EmptyState
          icon={<Globe2 className="h-6 w-6" />}
          title="No websites registered"
          description="Add authorized websites such as arunx.xyz, CyberTube, or SOCMind AI to run real HTTP/HTTPS and TLS checks. No metrics are simulated."
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {items.map((site) => (
            <Card key={site.id} className="p-5 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="font-semibold text-base">{site.name}</h2>
                  <p className="text-xs text-muted break-all">{site.target}</p>
                </div>
                <span className={`text-xs font-semibold uppercase px-2.5 py-1 rounded-full border ${statusColor(site.status)}`}>
                  {site.status}
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 text-sm pt-1">
                <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                  <div className="text-[11px] text-muted">24h Uptime</div>
                  <div className="font-semibold tabular-nums">
                    {site.uptime_24h_percent !== null ? `${site.uptime_24h_percent}%` : "No data"}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                  <div className="text-[11px] text-muted">Avg Latency</div>
                  <div className="font-semibold tabular-nums">
                    {site.avg_response_time_ms_24h !== null ? `${site.avg_response_time_ms_24h} ms` : "No data"}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                  <div className="text-[11px] text-muted">TLS Expiry</div>
                  <div className="font-semibold tabular-nums">
                    {site.latest_check?.tls_days_remaining !== null && site.latest_check?.tls_days_remaining !== undefined
                      ? `${site.latest_check.tls_days_remaining}d`
                      : "N/A"}
                  </div>
                </div>
              </div>

              <div className="text-xs text-muted">
                {site.latest_check ? (
                  <>
                    Last check: {new Date(site.latest_check.checked_at).toLocaleString()} · HTTP{" "}
                    {site.latest_check.status_code ?? "ERR"}
                    {site.latest_check.error_message ? ` · ${site.latest_check.error_message}` : ""}
                  </>
                ) : (
                  "Never checked yet."
                )}
              </div>
              <div className="text-[11px] text-muted border-t border-border/60 pt-2">
                {site.analytics_note} · SSE:{" "}
                <strong className={stream.status === "connected" ? "text-emerald-500" : "text-amber-500"}>
                  {stream.status}
                </strong>
              </div>

              <MetricSeriesChart
                title="Response Time (24h)"
                unit=" ms"
                points={latencyBySite[site.id] || []}
                color="#6366f1"
                height={120}
              />

              <div className="flex items-center gap-2 pt-1">
                {canProbe && (
                  <Button variant="default" onClick={() => void handleProbe(site.id)} disabled={probingId === site.id}>
                    <RefreshCw className={`h-3.5 w-3.5 mr-1.5 ${probingId === site.id ? "animate-spin" : ""}`} />
                    {probingId === site.id ? "Checking..." : "Check Now"}
                  </Button>
                )}
                {isAdmin && (
                  <Button variant="ghost" onClick={() => void handleDelete(site.id)} title="Remove website">
                    <Trash2 className="h-4 w-4 text-rose-500" />
                  </Button>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
