"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import * as maplibregl from "maplibre-gl";
import type { MapLayerMouseEvent, StyleSpecification } from "maplibre-gl";
import "maplibre-gl/dist/maplibre-gl.css";
import { Minus, Plus, RotateCcw } from "lucide-react";
import type { SeverityLevel, ThreatMapData, ThreatMapFeedItem, ThreatMapMarker } from "@/lib/types";
import { titleCase } from "@/lib/utils";

export const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: "#F43F5E",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#3B82F6",
  informational: "#64748B",
};

interface WorldFeature {
  properties?: { NAME?: string; name?: string; ADMIN?: string; ISO_A2?: string; iso_a2?: string };
  geometry?: {
    type: "Polygon" | "MultiPolygon";
    coordinates: number[][][] | number[][][][];
  };
}

function buildMapStyle(theme: "light" | "dark", visualMode: "standard" | "soc"): StyleSpecification {
  const isDark = theme === "dark";
  const ocean = isDark ? (visualMode === "soc" ? "#060A13" : "#090E18") : visualMode === "soc" ? "#EDF2F7" : "#F5F7FA";
  const land = isDark ? (visualMode === "soc" ? "#0F172A" : "#111827") : "#FFFFFF";
  const border = isDark ? (visualMode === "soc" ? "#1E293B" : "#263244") : "#CBD5E1";

  return {
    version: 8,
    sources: {
      world: { type: "geojson", data: "/geo/world.json" },
    },
    layers: [
      { id: "background", type: "background", paint: { "background-color": ocean } },
      { id: "countries-fill", type: "fill", source: "world", paint: { "fill-color": land, "fill-opacity": 1 } },
      { id: "countries-line", type: "line", source: "world", paint: { "line-color": border, "line-width": visualMode === "soc" ? 1 : 0.75 } },
    ],
  };
}

function projectLonLat(lon: number, lat: number, width: number, height: number): [number, number] {
  const x = ((lon + 180) / 360) * width;
  const y = ((90 - Math.max(-85, Math.min(85, lat))) / 170) * height;
  return [x, y];
}

function ringToPath(ring: number[][], w: number, h: number): string {
  if (!ring.length) return "";
  let d = "";
  for (let i = 0; i < ring.length; i++) {
    const [x, y] = projectLonLat(ring[i][0], ring[i][1], w, h);
    d += i === 0 ? `M${x.toFixed(1)},${y.toFixed(1)}` : `L${x.toFixed(1)},${y.toFixed(1)}`;
  }
  return d + "Z";
}

function canUseWebGL(): boolean {
  if (typeof window === "undefined" || typeof document === "undefined") return false;
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl2") || c.getContext("webgl") || c.getContext("experimental-webgl");
    return Boolean(gl);
  } catch {
    return false;
  }
}

export interface WorldThreatMapProps {
  data: ThreatMapData | null;
  visibleMarkers: ThreatMapMarker[];
  visibleArcs: Array<{ id: string; from: [number, number]; to: [number, number]; severity: SeverityLevel; asset_ref: string }>;
  theme: "light" | "dark";
  visualMode?: "standard" | "soc";
  showHeatmap?: boolean;
  showArcs?: boolean;
  reducedMotion?: boolean;
  loading?: boolean;
  heightClass?: string;
  compact?: boolean;
  onSelectThreat?: (item: ThreatMapFeedItem) => void;
  forceSvgFallback?: boolean;
  resetToken?: number;
}

export function WorldThreatMap({
  data,
  visibleMarkers,
  visibleArcs,
  theme,
  visualMode = "soc",
  showHeatmap = false,
  showArcs = true,
  reducedMotion = false,
  loading = false,
  heightClass = "h-[460px]",
  compact = false,
  onSelectThreat,
  forceSvgFallback = false,
  resetToken = 0,
}: WorldThreatMapProps) {
  const [renderer, setRenderer] = useState<"detecting" | "webgl" | "svg">("detecting");
  const [worldFeatures, setWorldFeatures] = useState<WorldFeature[]>([]);
  const [svgView, setSvgView] = useState({ zoom: 1, tx: 0, ty: 0 });
  const [hoveredCountry, setHoveredCountry] = useState<{ name: string; detail: string; x: number; y: number } | null>(null);
  const dragRef = useRef<{ active: boolean; x: number; y: number; tx: number; ty: number }>({
    active: false,
    x: 0,
    y: 0,
    tx: 0,
    ty: 0,
  });

  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const popupRef = useRef<maplibregl.Popup | null>(null);
  const markersRef = useRef<ThreatMapMarker[]>(visibleMarkers);
  const countriesByCodeRef = useRef<Record<string, { alerts: number; critical: number; name: string }>>({});
  const syncRef = useRef<(m: maplibregl.Map) => void>(() => {});

  markersRef.current = visibleMarkers;
  const countriesMap: Record<string, { alerts: number; critical: number; name: string }> = {};
  for (const c of data?.countries || []) {
    countriesMap[c.country_code.toUpperCase()] = { alerts: c.alerts, critical: c.critical, name: c.country_name };
  }
  countriesByCodeRef.current = countriesMap;

  useEffect(() => {
    if (forceSvgFallback) {
      setRenderer("svg");
      return;
    }
    setRenderer(canUseWebGL() ? "webgl" : "svg");
  }, [forceSvgFallback]);

  // Reset view when parent requests reset
  useEffect(() => {
    if (resetToken === 0) return;
    setSvgView({ zoom: 1, tx: 0, ty: 0 });
    mapRef.current?.easeTo({ center: [12, 20], zoom: compact ? 0.95 : 1.4, duration: reducedMotion ? 0 : 350 });
  }, [compact, reducedMotion, resetToken]);

  // Load local GeoJSON for SVG fallback
  useEffect(() => {
    if (renderer !== "svg" || worldFeatures.length > 0) return;
    let cancelled = false;
    fetch("/geo/world.json")
      .then((r) => r.json())
      .then((fc) => {
        if (!cancelled && Array.isArray(fc?.features)) {
          setWorldFeatures(fc.features as WorldFeature[]);
        }
      })
      .catch(() => {
        // Keep empty graticule if fetch fails transiently
      });
    return () => {
      cancelled = true;
    };
  }, [renderer, worldFeatures.length]);

  const syncDataLayers = useCallback(
    (map: maplibregl.Map) => {
      const alertGeo: GeoJSON.FeatureCollection = {
        type: "FeatureCollection",
        features: visibleMarkers.map((m) => ({
          type: "Feature",
          geometry: { type: "Point", coordinates: [m.longitude, m.latitude] },
          properties: {
            id: m.alert_id,
            risk: m.risk,
            severity: m.severity,
            color: SEVERITY_COLORS[m.severity] || "#64748B",
            asset_ref: m.asset_ref,
          },
        })),
      };
      const destGeo: GeoJSON.FeatureCollection = {
        type: "FeatureCollection",
        features: (data?.destination_assets || []).map((d) => ({
          type: "Feature",
          geometry: { type: "Point", coordinates: [d.longitude, d.latitude] },
          properties: { asset_ref: d.asset_ref, city: d.city, alerts: d.alerts },
        })),
      };
      const arcGeo: GeoJSON.FeatureCollection = {
        type: "FeatureCollection",
        features: visibleArcs.map((a) => ({
          type: "Feature",
          geometry: { type: "LineString", coordinates: [a.from, a.to] },
          properties: { id: a.id, color: SEVERITY_COLORS[a.severity] || "#64748B" },
        })),
      };

      const upsert = (id: string, geo: GeoJSON.FeatureCollection, extra?: Partial<maplibregl.GeoJSONSourceSpecification>) => {
        if (!map.getSource(id)) {
          map.addSource(id, { type: "geojson", data: geo, ...extra });
        } else {
          (map.getSource(id) as maplibregl.GeoJSONSource).setData(geo);
        }
      };

      upsert("soc-alerts", alertGeo, { cluster: true, clusterMaxZoom: 5, clusterRadius: 40 });
      upsert("soc-alerts-raw", alertGeo);
      upsert("soc-destinations", destGeo);
      upsert("soc-arcs", arcGeo);

      if (!map.getLayer("soc-arcs-line")) {
        map.addLayer({
          id: "soc-arcs-line",
          type: "line",
          source: "soc-arcs",
          paint: {
            "line-color": ["get", "color"],
            "line-width": 1.6,
            "line-opacity": showArcs ? 0.6 : 0,
            "line-dasharray": reducedMotion ? [1, 0] : [2, 2],
          },
        });
      } else {
        map.setPaintProperty("soc-arcs-line", "line-opacity", showArcs ? 0.6 : 0);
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
            "heatmap-radius": 26,
            "heatmap-opacity": 0.7,
            "heatmap-color": [
              "interpolate",
              ["linear"],
              ["heatmap-density"],
              0, "rgba(59,130,246,0)",
              0.35, "rgba(59,130,246,0.5)",
              0.65, "rgba(245,158,11,0.7)",
              1, "rgba(244,63,94,0.9)",
            ],
          },
        });
      } else {
        map.setLayoutProperty("soc-heatmap", "visibility", showHeatmap ? "visible" : "none");
      }

      if (!map.getLayer("soc-destinations-ring")) {
        map.addLayer({
          id: "soc-destinations-ring",
          type: "circle",
          source: "soc-destinations",
          paint: {
            "circle-color": "transparent",
            "circle-radius": 9,
            "circle-stroke-width": 2,
            "circle-stroke-color": "#0EA5E9",
          },
        });
      }

      if (!map.getLayer("soc-clusters")) {
        map.addLayer({
          id: "soc-clusters",
          type: "circle",
          source: "soc-alerts",
          filter: ["has", "point_count"],
          paint: {
            "circle-color": "#2563EB",
            "circle-radius": ["step", ["get", "point_count"], 14, 5, 19, 15, 24],
            "circle-opacity": 0.88,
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
          layout: { "text-field": "{point_count_abbreviated}", "text-size": 11 },
          paint: { "text-color": "#FFFFFF" },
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
            "circle-radius": ["interpolate", ["linear"], ["get", "risk"], 20, 11, 100, 18],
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
            "circle-radius": ["interpolate", ["linear"], ["get", "risk"], 20, 5, 100, 8.5],
            "circle-stroke-width": 1.5,
            "circle-stroke-color": "#FFFFFF",
          },
        });
      }
    },
    [data?.destination_assets, reducedMotion, showArcs, showHeatmap, visibleArcs, visibleMarkers]
  );

  syncRef.current = syncDataLayers;

  useEffect(() => {
    if (renderer !== "webgl" || !mapContainerRef.current || mapRef.current) return;
    try {
      maplibregl.setWorkerUrl("/geo/maplibre-gl-worker.mjs");
      const map = new maplibregl.Map({
        container: mapContainerRef.current,
        style: buildMapStyle(theme, visualMode),
        center: [12, 20],
        zoom: compact ? 0.95 : 1.4,
        attributionControl: false,
      });
      map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");
      const popup = new maplibregl.Popup({ closeButton: false, closeOnClick: false, maxWidth: "240px" });
      popupRef.current = popup;

      map.on("load", () => syncRef.current(map));
      map.on("click", "soc-unclustered-point", (e: MapLayerMouseEvent) => {
        const alertId = e.features?.[0]?.properties?.id;
        const found = markersRef.current.find((m) => m.alert_id === alertId);
        if (found && onSelectThreat) onSelectThreat(found);
      });
      map.on("click", "soc-clusters", async (e: MapLayerMouseEvent) => {
        const features = map.queryRenderedFeatures(e.point, { layers: ["soc-clusters"] });
        const clusterId = features[0]?.properties?.cluster_id;
        const src = map.getSource("soc-alerts") as maplibregl.GeoJSONSource | undefined;
        if (!clusterId || !src) return;
        try {
          const zoom = await src.getClusterExpansionZoom(clusterId);
          const geom = features[0].geometry as GeoJSON.Point;
          map.easeTo({ center: geom.coordinates as [number, number], zoom, duration: reducedMotion ? 0 : 350 });
        } catch {
          // ignore
        }
      });
      map.on("mousemove", "countries-fill", (e: MapLayerMouseEvent) => {
        const props = e.features?.[0]?.properties || {};
        const name = String(props.NAME || props.name || props.ADMIN || "");
        const iso = String(props.ISO_A2 || props.iso_a2 || "").toUpperCase();
        if (!name) {
          popup.remove();
          return;
        }
        const stat = countriesByCodeRef.current[iso];
        const detail = stat ? `${stat.alerts} alert(s), ${stat.critical} critical` : "0 observed alerts";
        popup
          .setLngLat(e.lngLat)
          .setHTML(`<div style="font-size:11px;line-height:1.3"><strong>${name}</strong><div>${detail}</div></div>`)
          .addTo(map);
      });
      map.on("mouseleave", "countries-fill", () => popup.remove());
      map.on("mouseenter", "soc-unclustered-point", () => {
        map.getCanvas().style.cursor = "pointer";
      });
      map.on("mouseleave", "soc-unclustered-point", () => {
        map.getCanvas().style.cursor = "";
      });
      map.on("error", () => {
        // Non-fatal tile/style warnings
      });

      mapRef.current = map;
    } catch {
      setRenderer("svg");
    }

    return () => {
      popupRef.current?.remove();
      popupRef.current = null;
      if (mapRef.current) {
        mapRef.current.remove();
        mapRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [renderer]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || renderer !== "webgl") return;
    map.setStyle(buildMapStyle(theme, visualMode));
    map.once("style.load", () => syncRef.current(map));
  }, [renderer, theme, visualMode]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || renderer !== "webgl") return;
    if (map.isStyleLoaded()) syncDataLayers(map);
    else map.once("idle", () => syncRef.current(map));
  }, [renderer, syncDataLayers]);

  const W = 1000;
  const H = 480;
  const isDark = theme === "dark";
  const oceanFill = isDark ? (visualMode === "soc" ? "#060A13" : "#090E18") : visualMode === "soc" ? "#EDF2F7" : "#F5F7FA";
  const landFill = isDark ? "#0F172A" : "#FFFFFF";
  const borderStroke = isDark ? "#1E293B" : "#CBD5E1";

  const countryPaths = useMemo(() => {
    return worldFeatures.map((feat, idx) => {
      const geom = feat.geometry;
      let d = "";
      if (geom?.type === "Polygon") {
        d = (geom.coordinates as number[][][]).map((ring) => ringToPath(ring, W, H)).join(" ");
      } else if (geom?.type === "MultiPolygon") {
        d = (geom.coordinates as number[][][][])
          .map((poly) => poly.map((ring) => ringToPath(ring, W, H)).join(" "))
          .join(" ");
      }
      const name = feat.properties?.NAME || feat.properties?.ADMIN || feat.properties?.name || "";
      const iso = (feat.properties?.ISO_A2 || feat.properties?.iso_a2 || "").toUpperCase();
      return { key: `${iso || "c"}-${idx}`, d, name, iso };
    });
  }, [worldFeatures]);

  return (
    <div className={`relative w-full overflow-hidden ${heightClass}`} data-testid="threat-map-root">
      {renderer === "webgl" && (
        <div ref={mapContainerRef} className="h-full w-full" data-testid="threat-map-canvas" />
      )}

      {renderer === "svg" && (
        <div
          className="relative h-full w-full select-none cursor-grab active:cursor-grabbing"
          style={{ backgroundColor: oceanFill }}
          data-testid="threat-map-svg-fallback"
          onPointerDown={(e) => {
            dragRef.current = { active: true, x: e.clientX, y: e.clientY, tx: svgView.tx, ty: svgView.ty };
          }}
          onPointerMove={(e) => {
            if (!dragRef.current.active) return;
            setSvgView((v) => ({
              ...v,
              tx: dragRef.current.tx + (e.clientX - dragRef.current.x),
              ty: dragRef.current.ty + (e.clientY - dragRef.current.y),
            }));
          }}
          onPointerUp={() => {
            dragRef.current.active = false;
          }}
          onPointerLeave={() => {
            dragRef.current.active = false;
            setHoveredCountry(null);
          }}
        >
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="h-full w-full"
            preserveAspectRatio="xMidYMid meet"
            role="img"
            aria-label="Interactive world threat map (SVG geographic fallback)"
          >
            <g transform={`translate(${svgView.tx} ${svgView.ty}) translate(${W / 2} ${H / 2}) scale(${svgView.zoom}) translate(${-W / 2} ${-H / 2})`}>
              {/* Subtle graticule lines */}
              {[-60, -30, 0, 30, 60].map((lat) => {
                const [, y] = projectLonLat(0, lat, W, H);
                return <line key={lat} x1={0} x2={W} y1={y} y2={y} stroke={borderStroke} strokeOpacity={0.35} strokeWidth={0.6} />;
              })}
              {[-120, -60, 0, 60, 120].map((lon) => {
                const [x] = projectLonLat(lon, 0, W, H);
                return <line key={lon} y1={0} y2={H} x1={x} x2={x} stroke={borderStroke} strokeOpacity={0.35} strokeWidth={0.6} />;
              })}

              {/* Countries */}
              {countryPaths.map((c) => (
                <path
                  key={c.key}
                  d={c.d}
                  fill={landFill}
                  stroke={borderStroke}
                  strokeWidth={0.7}
                  onMouseMove={(e) => {
                    const stat = countriesByCodeRef.current[c.iso];
                    setHoveredCountry({
                      name: c.name,
                      detail: stat ? `${stat.alerts} alert(s), ${stat.critical} critical` : "0 observed alerts",
                      x: e.nativeEvent.offsetX,
                      y: e.nativeEvent.offsetY,
                    });
                  }}
                />
              ))}

              {/* Arcs */}
              {showArcs &&
                visibleArcs.map((a) => {
                  const [x1, y1] = projectLonLat(a.from[0], a.from[1], W, H);
                  const [x2, y2] = projectLonLat(a.to[0], a.to[1], W, H);
                  const mx = (x1 + x2) / 2;
                  const my = Math.min(y1, y2) - Math.min(90, Math.hypot(x2 - x1, y2 - y1) * 0.25);
                  return (
                    <path
                      key={a.id}
                      d={`M${x1},${y1} Q${mx},${my} ${x2},${y2}`}
                      fill="none"
                      stroke={SEVERITY_COLORS[a.severity] || "#64748B"}
                      strokeWidth={1.6}
                      strokeOpacity={0.65}
                      strokeDasharray={reducedMotion ? undefined : "4 4"}
                    />
                  );
                })}

              {/* Destination Asset Rings */}
              {(data?.destination_assets || []).map((d) => {
                const [cx, cy] = projectLonLat(d.longitude, d.latitude, W, H);
                return (
                  <circle
                    key={d.asset_ref}
                    cx={cx}
                    cy={cy}
                    r={7}
                    fill="none"
                    stroke="#0EA5E9"
                    strokeWidth={2}
                  />
                );
              })}

              {/* Event Markers */}
              {visibleMarkers.map((m) => {
                const [cx, cy] = projectLonLat(m.longitude, m.latitude, W, H);
                const color = SEVERITY_COLORS[m.severity] || "#64748B";
                return (
                  <g
                    key={m.alert_id}
                    className="cursor-pointer"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectThreat?.(m);
                    }}
                  >
                    <circle cx={cx} cy={cy} r={10} fill={color} fillOpacity={0.22} />
                    <circle cx={cx} cy={cy} r={5} fill={color} stroke="#FFFFFF" strokeWidth={1.4} />
                  </g>
                );
              })}
            </g>
          </svg>

          {/* SVG Zoom Controls */}
          <div className="absolute right-3 top-3 flex flex-col gap-1 rounded-lg border border-border bg-surface/90 p-1 shadow-sm">
            <button
              type="button"
              aria-label="Zoom in"
              className="rounded p-1 hover:bg-surface-hover text-ink"
              onClick={() => setSvgView((v) => ({ ...v, zoom: Math.min(5, v.zoom * 1.25) }))}
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              aria-label="Zoom out"
              className="rounded p-1 hover:bg-surface-hover text-ink"
              onClick={() => setSvgView((v) => ({ ...v, zoom: Math.max(0.75, v.zoom / 1.25) }))}
            >
              <Minus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              aria-label="Reset zoom"
              className="rounded p-1 hover:bg-surface-hover text-ink"
              onClick={() => setSvgView({ zoom: 1, tx: 0, ty: 0 })}
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>

          {hoveredCountry && (
            <div
              className="pointer-events-none absolute z-10 rounded-md border border-border bg-surface/95 px-2 py-1 text-[11px] shadow-md text-ink"
              style={{ left: Math.min(hoveredCountry.x + 12, 700), top: Math.max(8, hoveredCountry.y - 36) }}
            >
              <div className="font-semibold">{hoveredCountry.name}</div>
              <div className="text-muted">{hoveredCountry.detail}</div>
            </div>
          )}

          <div className="absolute right-3 bottom-3 rounded bg-surface/85 px-2 py-0.5 text-[10px] text-muted border border-border">
            SVG Fallback (WebGL unavailable)
          </div>
        </div>
      )}

      {/* Legend Overlay */}
      <div className="pointer-events-auto absolute bottom-3 left-3 flex flex-wrap items-center gap-2.5 rounded-xl border border-border bg-surface/90 px-2.5 py-1 text-[11px] backdrop-blur-md">
        {(["critical", "high", "medium", "low", "informational"] as SeverityLevel[]).map((sev) => (
          <span key={sev} className="flex items-center gap-1 text-ink">
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[sev] }} />
            {titleCase(sev)}
          </span>
        ))}
        <span className="flex items-center gap-1 text-muted">
          <span className="h-2 w-2 rounded-full border-2 border-sky-500" />
          Target
        </span>
      </div>

      {loading && (
        <div className="absolute right-14 top-3 rounded-lg border border-border bg-surface/90 px-2.5 py-1 text-[11px] text-muted">
          Refreshing…
        </div>
      )}
    </div>
  );
}
