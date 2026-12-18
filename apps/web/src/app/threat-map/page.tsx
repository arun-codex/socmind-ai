"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import * as maplibregl from "maplibre-gl";
import type { StyleSpecification, MapLayerMouseEvent } from "maplibre-gl";
import "maplibre-gl/dist/maplibre-gl.css";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Compass,
  Flame,
  Globe2,
  Info,
  Layers,
  MapPin,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { SeverityLevel, ThreatMapData, ThreatMapMarker } from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useSocStore } from "@/store/use-soc-store";
import { useTheme } from "@/components/theme-provider";
import { AnimatedCounter } from "@/components/ui/animated-counter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: "#F43F5E",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#10B981",
  informational: "#3B82F6",
};

function SeverityIcon({ severity }: { severity: SeverityLevel }) {
  if (severity === "critical") return <AlertOctagon className="h-3.5 w-3.5 text-rose-500" />;
  if (severity === "high") return <AlertTriangle className="h-3.5 w-3.5 text-orange-500" />;
  if (severity === "medium") return <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />;
  return <Info className="h-3.5 w-3.5 text-emerald-500" />;
}

function buildMapStyle(theme: "light" | "dark", visualMode: "standard" | "soc"): StyleSpecification {
  const isDark = theme === "dark";
  const ocean = isDark ? (visualMode === "soc" ? "#060A13" : "#090E18") : visualMode === "soc" ? "#EDF2F7" : "#F5F7FA";
  const land = isDark ? (visualMode === "soc" ? "#0F172A" : "#111827") : "#FFFFFF";
  const border = isDark ? (visualMode === "soc" ? "#1E293B" : "#263244") : "#CBD5E1";

  return {
    version: 8,
    sources: {
      world: {
        type: "geojson",
        data: "/geo/world.json",
      },
    },
    layers: [
      {
        id: "background",
        type: "background",
        paint: { "background-color": ocean },
      },
      {
        id: "countries-fill",
        type: "fill",
        source: "world",
        paint: {
          "fill-color": land,
          "fill-opacity": 1,
        },
      },
      {
        id: "countries-line",
        type: "line",
        source: "world",
        paint: {
          "line-color": border,
          "line-width": visualMode === "soc" ? 1 : 0.75,
        },
      },
    ],
  };
}

export default function ThreatMapPage() {
  const { resolved } = useTheme();
  const { dataMode, openCopilot } = useSocStore();

  const [data, setData] = useState<ThreatMapData | null>(null);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [regionFilter, setRegionFilter] = useState<string>("");
  const [visualMode, setVisualMode] = useState<"standard" | "soc">("soc");
  const [showHeatmap, setShowHeatmap] = useState(false);
  const [showArcs, setShowArcs] = useState(true);
  const [liveRefresh, setLiveRefresh] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [playbackPct, setPlaybackPct] = useState(100);
  const [playingBack, setPlayingBack] = useState(false);
  const [selectedMarker, setSelectedMarker] = useState<ThreatMapMarker | null>(null);
  const [mapError, setMapError] = useState<string | null>(null);

  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const markersRef = useRef<ThreatMapMarker[]>([]);
  const syncRef = useRef<(m: maplibregl.Map) => void>(() => {});

  const loadMap = useCallback(async () => {
    try {
      const res = await api.getThreatMap({
        data_mode: dataMode,
        severity: severityFilter || undefined,
        region: regionFilter || undefined,
      });
      setData(res);
    } catch {
      // Keep prior state if transient network failure occurs
    } finally {
      setLoading(false);
    }
  }, [dataMode, regionFilter, severityFilter]);

  useEffect(() => {
    setLoading(true);
    loadMap();
  }, [loadMap]);

  useEffect(() => {
    if (!liveRefresh) return;
    const id = window.setInterval(loadMap, 5000);
    return () => window.clearInterval(id);
  }, [liveRefresh, loadMap]);

  // Historical playback scrub timer
  useEffect(() => {
    if (!playingBack) return;
    const id = window.setInterval(() => {
      setPlaybackPct((prev) => {
        if (prev >= 100) {
          setPlayingBack(false);
          return 100;
        }
        return Math.min(100, prev + 10);
      });
    }, 800);
    return () => window.clearInterval(id);
  }, [playingBack]);

  const visibleMarkers = useMemo(() => {
    const all = data?.markers || [];
    if (playbackPct >= 100 || all.length === 0) return all;
    const sorted = [...all].sort((a, b) => a.window_start.localeCompare(b.window_start));
    const take = Math.max(1, Math.ceil((sorted.length * playbackPct) / 100));
    return sorted.slice(0, take);
  }, [data?.markers, playbackPct]);

  markersRef.current = visibleMarkers;

  const visibleArcs = useMemo(() => {
    if (!showArcs || !data?.arcs) return [];
      const markerIds = new Set(visibleMarkers.map((m) => m.alert_id));
    return data.arcs.filter((a) => markerIds.has(a.id));
  }, [data?.arcs, showArcs, visibleMarkers]);

  const syncDataLayers = useCallback(
    (map: maplibregl.Map) => {
      const markerFeatures = visibleMarkers.map((m) => ({
        type: "Feature" as const,
        geometry: {
          type: "Point" as const,
          coordinates: [m.longitude, m.latitude] as [number, number],
        },
        properties: {
          id: m.alert_id,
          risk: m.risk,
          severity: m.severity,
          color: SEVERITY_COLORS[m.severity] || "#3B82F6",
          asset_ref: m.asset_ref,
          city: m.city || "",
          country_name: m.country_name || "",
        },
      }));

      const arcFeatures = visibleArcs.map((a) => ({
        type: "Feature" as const,
        geometry: {
          type: "LineString" as const,
          coordinates: [a.from, a.to],
        },
        properties: {
          id: a.id,
          color: SEVERITY_COLORS[a.severity] || "#3B82F6",
        },
      }));

      const alertGeo = { type: "FeatureCollection" as const, features: markerFeatures };
      const arcGeo = { type: "FeatureCollection" as const, features: arcFeatures };

      if (!map.getSource("soc-alerts")) {
        map.addSource("soc-alerts", {
          type: "geojson",
          data: alertGeo,
          cluster: true,
          clusterMaxZoom: 5,
          clusterRadius: 42,
        });
      } else {
        (map.getSource("soc-alerts") as maplibregl.GeoJSONSource).setData(alertGeo);
      }

      if (!map.getSource("soc-alerts-raw")) {
        map.addSource("soc-alerts-raw", {
          type: "geojson",
          data: alertGeo,
        });
      } else {
        (map.getSource("soc-alerts-raw") as maplibregl.GeoJSONSource).setData(alertGeo);
      }

      if (!map.getSource("soc-arcs")) {
        map.addSource("soc-arcs", {
          type: "geojson",
          data: arcGeo,
        });
      } else {
        (map.getSource("soc-arcs") as maplibregl.GeoJSONSource).setData(arcGeo);
      }

      if (!map.getLayer("soc-arcs-line")) {
        map.addLayer({
          id: "soc-arcs-line",
          type: "line",
          source: "soc-arcs",
          paint: {
            "line-color": ["get", "color"],
            "line-width": 1.6,
            "line-opacity": showArcs ? 0.55 : 0,
            "line-dasharray": [2, 2],
          },
        });
      } else {
        map.setPaintProperty("soc-arcs-line", "line-opacity", showArcs ? 0.55 : 0);
      }

      if (!map.getLayer("soc-heatmap")) {
        map.addLayer({
          id: "soc-heatmap",
          type: "heatmap",
          source: "soc-alerts-raw",
          layout: { visibility: showHeatmap ? "visible" : "none" },
          paint: {
            "heatmap-weight": ["interpolate", ["linear"], ["get", "risk"], 0, 0.2, 100, 1],
            "heatmap-intensity": 1.1,
            "heatmap-radius": 28,
            "heatmap-opacity": 0.7,
            "heatmap-color": [
              "interpolate",
              ["linear"],
              ["heatmap-density"],
              0,
              "rgba(37, 99, 235, 0)",
              0.3,
              "rgba(59, 130, 246, 0.5)",
              0.6,
              "rgba(245, 158, 11, 0.7)",
              1,
              "rgba(244, 63, 94, 0.9)",
            ],
          },
        });
      } else {
        map.setLayoutProperty("soc-heatmap", "visibility", showHeatmap ? "visible" : "none");
      }

      if (!map.getLayer("soc-clusters")) {
        map.addLayer({
          id: "soc-clusters",
          type: "circle",
          source: "soc-alerts",
          filter: ["has", "point_count"],
          paint: {
            "circle-color": "#2563EB",
            "circle-radius": ["step", ["get", "point_count"], 15, 5, 20, 15, 26],
            "circle-opacity": 0.85,
            "circle-stroke-width": 2,
            "circle-stroke-color": "#FFFFFF",
          },
        });
      }

      if (!map.getLayer("soc-cluster-count")) {
        map.addLayer({
          id: "soc-cluster-count",
          type: "symbol",
          source: "soc-alerts",
          filter: ["has", "point_count"],
          layout: {
            "text-field": "{point_count_abbreviated}",
            "text-size": 12,
          },
          paint: {
            "text-color": "#FFFFFF",
          },
        });
      }

      if (!map.getLayer("soc-unclustered-halo")) {
        map.addLayer({
          id: "soc-unclustered-halo",
          type: "circle",
          source: "soc-alerts",
          filter: ["!", ["has", "point_count"]],
          paint: {
            "circle-color": ["get", "color"],
            "circle-radius": ["interpolate", ["linear"], ["get", "risk"], 20, 12, 100, 19],
            "circle-opacity": 0.24,
          },
        });
      }

      if (!map.getLayer("soc-unclustered-point")) {
        map.addLayer({
          id: "soc-unclustered-point",
          type: "circle",
          source: "soc-alerts",
          filter: ["!", ["has", "point_count"]],
          paint: {
            "circle-color": ["get", "color"],
            "circle-radius": ["interpolate", ["linear"], ["get", "risk"], 20, 5.5, 100, 9],
            "circle-stroke-width": 1.5,
            "circle-stroke-color": "#FFFFFF",
          },
        });
      }
    },
    [showArcs, showHeatmap, visibleArcs, visibleMarkers]
  );

  // Initialize MapLibre once
  useEffect(() => {
    if (!mapContainerRef.current || mapRef.current) return;

    try {
      maplibregl.setWorkerUrl("/geo/maplibre-gl-worker.mjs");
      const map = new maplibregl.Map({
        container: mapContainerRef.current,
        style: buildMapStyle(resolved, visualMode),
        center: [12, 22],
        zoom: 1.45,
        attributionControl: false,
      });

      map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");

      map.on("load", () => {
        syncRef.current(map);
      });

      map.on("click", "soc-unclustered-point", (e: MapLayerMouseEvent) => {
        const feat = e.features?.[0];
        const alertId = feat?.properties?.id;
        if (!alertId) return;
        const found = markersRef.current.find((m) => m.alert_id === alertId);
        if (found) setSelectedMarker(found);
      });

      map.on("click", "soc-clusters", async (e: MapLayerMouseEvent) => {
        const features = map.queryRenderedFeatures(e.point, { layers: ["soc-clusters"] });
        const clusterId = features[0]?.properties?.cluster_id;
        if (!clusterId) return;
        const src = map.getSource("soc-alerts") as maplibregl.GeoJSONSource | undefined;
        if (!src) return;
        try {
          const zoom = await src.getClusterExpansionZoom(clusterId);
          const geom = features[0].geometry as GeoJSON.Point;
          map.easeTo({ center: geom.coordinates as [number, number], zoom });
        } catch {
          // ignore
        }
      });

      map.on("mouseenter", "soc-unclustered-point", () => {
        map.getCanvas().style.cursor = "pointer";
      });
      map.on("mouseleave", "soc-unclustered-point", () => {
        map.getCanvas().style.cursor = "";
      });
      map.on("error", () => {
        // Non-fatal style/tile warnings should not crash the page
      });

      mapRef.current = map;
      setMapError(null);
    } catch (err) {
      setMapError(err instanceof Error ? err.message : "Interactive WebGL map unavailable in this browser.");
    }

    return () => {
      if (mapRef.current) {
        mapRef.current.remove();
        mapRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  syncRef.current = syncDataLayers;

  // Sync style when theme or visualMode changes
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    map.setStyle(buildMapStyle(resolved, visualMode));
    map.once("style.load", () => {
      syncRef.current(map);
    });
  }, [resolved, visualMode]);

  // Sync GeoJSON data layers when filters/markers/toggles update
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    if (map.isStyleLoaded()) {
      syncDataLayers(map);
    } else {
      map.once("idle", () => syncRef.current(map));
    }
  }, [syncDataLayers]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    const t = window.setTimeout(() => map.resize(), 180);
    return () => window.clearTimeout(t);
  }, [fullscreen]);

  const summary = data?.summary || {
    geolocated_alerts: 0,
    countries_represented: 0,
    active_critical_alerts: 0,
    unique_source_ips: 0,
    unlocated_events: 0,
  };

  return (
    <div className={fullscreen ? "fixed inset-0 z-50 overflow-y-auto bg-[var(--bg)] p-4 sm:p-6" : "space-y-6"}>
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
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
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {dataMode === "demo"
              ? "Demonstration alerts carry explicit synthetic geographic metadata mapped from RFC 5737 test ranges."
              : "IP geolocation is approximate and optional; private or unlocated IPs remain outside coordinate plotting."}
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
          <Button variant="default" size="sm" onClick={loadMap}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
          <Button variant="default" size="sm" onClick={() => setFullscreen((v) => !v)} aria-label="Toggle fullscreen map">
            {fullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>

      {/* Top KPI Row */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[var(--muted)]">Geolocated Alerts</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.geolocated_alerts} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[var(--muted)]">Countries Represented</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.countries_represented} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[var(--muted)]">Active Critical Alerts</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-rose-500">
              <AnimatedCounter value={summary.active_critical_alerts} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[var(--muted)]">Unique Source IPs</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--ink)]">
              <AnimatedCounter value={summary.unique_source_ips} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-[var(--muted)]">Events Without Geo</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-[var(--muted)]">
              <AnimatedCounter value={summary.unlocated_events} />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Filters & Playback Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 p-3">
          <div className="flex flex-wrap items-center gap-2">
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
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="text-[var(--muted)]">Playback window:</span>
            <input
              type="range"
              min={10}
              max={100}
              step={10}
              value={playbackPct}
              onChange={(e) => setPlaybackPct(Number(e.target.value))}
              aria-label="Historical playback scrubber"
              className="w-32 accent-[var(--primary)]"
            />
            <span className="w-10 tabular-nums text-[var(--ink)]">{playbackPct}%</span>
            <Button
              variant="default"
              size="sm"
              onClick={() => {
                if (!playingBack && playbackPct >= 100) setPlaybackPct(10);
                setPlayingBack((v) => !v);
              }}
            >
              {playingBack ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {playingBack ? "Pause" : "Replay"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Main Map + Right Analytics Panel */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="relative overflow-hidden xl:col-span-8">
          <div className="relative h-[430px] w-full sm:h-[490px]">
            {mapError ? (
              <div className="flex h-full flex-col items-center justify-center p-6 text-center">
                <Globe2 className="h-10 w-10 text-[var(--muted)]" />
                <p className="mt-2 text-sm font-medium text-[var(--ink)]">Map Renderer Fallback Active</p>
                <p className="mt-1 max-w-md text-xs text-[var(--muted)]">{mapError}</p>
              </div>
            ) : (
              <div ref={mapContainerRef} className="h-full w-full" data-testid="threat-map-canvas" />
            )}

            {/* Legend Overlay */}
            <div className="pointer-events-auto absolute bottom-3 left-3 flex flex-wrap items-center gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)]/90 px-3 py-1.5 text-[11px] backdrop-blur-md">
              {(["critical", "high", "medium", "low"] as SeverityLevel[]).map((sev) => (
                <span key={sev} className="flex items-center gap-1.5 text-[var(--ink)]">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[sev] }} />
                  {titleCase(sev)}
                </span>
              ))}
            </div>

            {loading && (
              <div className="absolute right-3 top-3 rounded-lg border border-[var(--border)] bg-[var(--surface)]/90 px-2.5 py-1 text-[11px] text-[var(--muted)]">
                Refreshing markers…
              </div>
            )}
          </div>
        </Card>

        {/* Right Side Panel */}
        <div className="space-y-4 xl:col-span-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <Layers className="h-4 w-4 text-[var(--primary)]" />
                Severity Breakdown
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              {(["critical", "high", "medium", "low"] as SeverityLevel[]).map((sev) => {
                const count = data?.by_severity?.[sev] || 0;
                return (
                  <div key={sev} className="flex items-center justify-between rounded-lg bg-[var(--elevated)] px-3 py-2">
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
                <Activity className="h-4 w-4 text-[var(--primary)]" />
                Most Affected Assets
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              {(data?.by_asset || []).length === 0 ? (
                <p className="text-[var(--muted)]">No geolocated asset activity in this mode.</p>
              ) : (
                data?.by_asset.map((a) => (
                  <div key={a.asset_ref} className="flex items-center justify-between rounded-lg border border-[var(--border)] px-3 py-2">
                    <span className="font-mono text-[var(--ink)]">{a.asset_ref}</span>
                    <span className="tabular-nums text-[var(--muted)]">{a.count} alerts</span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Selected Marker Detail Panel */}
      {selectedMarker && (
        <Card className="border-[var(--primary)]/40">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <MapPin className="h-4 w-4 text-[var(--primary)]" />
              Selected Alert Location · <span className="font-mono">{selectedMarker.alert_id}</span>
            </CardTitle>
            <button
              type="button"
              onClick={() => setSelectedMarker(null)}
              className="rounded-md p-1 text-[var(--muted)] hover:bg-[var(--elevated)]"
              aria-label="Close marker details"
            >
              <X className="h-4 w-4" />
            </button>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <div className="text-[var(--muted)]">Approximate Location</div>
              <div className="mt-1 font-medium text-[var(--ink)]">
                {[selectedMarker.city, selectedMarker.country_name].filter(Boolean).join(", ") || "Unknown"}
              </div>
              <div className="mt-0.5 text-[11px] text-[var(--muted)]">
                {selectedMarker.is_simulated ? "Simulated Demo Location" : `Provider: ${selectedMarker.provider}`}
              </div>
            </div>
            <div>
              <div className="text-[var(--muted)]">Source IP & Target Asset</div>
              <div className="mt-1 font-mono text-[var(--ink)]">{selectedMarker.source_ip}</div>
              <div className="mt-0.5 text-[var(--muted)]">Asset: {selectedMarker.asset_ref}</div>
            </div>
            <div>
              <div className="text-[var(--muted)]">Severity & Risk Score</div>
              <div className="mt-1 flex items-center gap-2">
                <SeverityIcon severity={selectedMarker.severity} />
                <span className="font-medium text-[var(--ink)]">
                  {titleCase(selectedMarker.severity)} · Risk {selectedMarker.risk}
                </span>
              </div>
              <div className="mt-0.5 text-[var(--muted)]">
                Rules: {selectedMarker.rule_ids.join(", ") || "None"} · {formatUtcTime(selectedMarker.window_start)}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 sm:justify-end">
              <Link href="/alerts">
                <Button variant="default" size="sm">
                  View Alert
                </Button>
              </Link>
              <Button
                variant="primary"
                size="sm"
                onClick={() =>
                  openCopilot({
                    type: "alert",
                    id: selectedMarker.alert_id,
                    label: `${selectedMarker.asset_ref} (${selectedMarker.source_ip})`,
                    initialPrompt: `Explain alert ${selectedMarker.alert_id} originating near ${selectedMarker.city || "unknown"} (${selectedMarker.source_ip}) targeting ${selectedMarker.asset_ref}.`,
                  })
                }
              >
                <Sparkles className="h-3.5 w-3.5" />
                Ask AI Copilot
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Bottom Section: Countries Table + Geolocated Alerts List */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Activity by Country</CardTitle>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            {(data?.countries || []).length === 0 ? (
              <p className="text-xs text-[var(--muted)]">No country statistics available in current filter.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border)] text-[var(--muted)]">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Country</th>
                    <th className="py-2 pr-3 font-medium">Code</th>
                    <th className="py-2 pr-3 font-medium">Alerts</th>
                    <th className="py-2 pr-3 font-medium">Critical</th>
                    <th className="py-2 font-medium">Max Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {data?.countries.map((c) => (
                    <tr key={c.country_code}>
                      <td className="py-2 pr-3 font-medium text-[var(--ink)]">{c.country_name}</td>
                      <td className="py-2 pr-3 font-mono text-[var(--muted)]">{c.country_code}</td>
                      <td className="py-2 pr-3 tabular-nums">{c.alerts}</td>
                      <td className="py-2 pr-3 tabular-nums text-rose-500">{c.critical}</td>
                      <td className="py-2 tabular-nums font-medium">{c.max_risk}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Recent Geographical Alerts ({visibleMarkers.length})</CardTitle>
          </CardHeader>
          <CardContent className="max-h-72 space-y-2 overflow-y-auto text-xs">
            {visibleMarkers.length === 0 ? (
              <p className="text-[var(--muted)]">
                No alerts with valid coordinates. Run the Demo Simulator or ingest events with public IPs + GeoIP.
              </p>
            ) : (
              visibleMarkers.map((m) => (
                <button
                  key={m.alert_id}
                  type="button"
                  onClick={() => {
                    setSelectedMarker(m);
                    mapRef.current?.easeTo({ center: [m.longitude, m.latitude], zoom: 3.5 });
                  }}
                  className="flex w-full items-center justify-between rounded-lg border border-[var(--border)] px-3 py-2 text-left transition hover:bg-[var(--elevated)]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityIcon severity={m.severity} />
                      <span className="truncate font-medium text-[var(--ink)]">
                        {m.city || m.country_name || m.country_code} · {m.asset_ref}
                      </span>
                      {m.is_simulated && (
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600 dark:text-amber-300">
                          Sim
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--muted)]">
                      {m.source_ip} · {m.rule_ids.join(", ")} · {formatUtcTime(m.window_start)}
                    </div>
                  </div>
                  <span className="ml-3 shrink-0 rounded-full bg-[var(--elevated)] px-2 py-0.5 font-semibold tabular-nums">
                    {m.risk}
                  </span>
                </button>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
