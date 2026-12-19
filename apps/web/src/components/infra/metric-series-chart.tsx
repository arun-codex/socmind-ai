"use client";

import React from "react";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export interface SeriesPoint {
  timestamp: string;
  avg: number;
  min?: number;
  max?: number;
}

export function MetricSeriesChart({
  title,
  unit,
  points,
  color = "#3b82f6",
  height = 170,
}: {
  title: string;
  unit: string;
  points: SeriesPoint[];
  color?: string;
  height?: number;
}) {
  const formatted = points.map((p) => ({
    ...p,
    label: new Date(p.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  }));

  return (
    <div className="rounded-xl border border-border bg-bg/50 p-3.5">
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-semibold text-ink">{title}</span>
        {points.length > 0 ? (
          <span className="text-[11px] text-muted tabular-nums">
            Latest: {points[points.length - 1].avg.toFixed(1)}
            {unit}
          </span>
        ) : (
          <span className="text-[11px] text-muted">No samples yet</span>
        )}
      </div>
      {points.length === 0 ? (
        <div
          className="flex items-center justify-center text-xs text-muted border border-dashed border-border rounded-lg"
          style={{ height }}
        >
          No real data recorded in selected window.
        </div>
      ) : (
        <div style={{ width: "100%", height }}>
          <ResponsiveContainer>
            <LineChart data={formatted} margin={{ top: 6, right: 8, bottom: 0, left: -16 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
              <XAxis dataKey="label" tick={{ fontSize: 10 }} stroke="rgba(148,163,184,0.6)" />
              <YAxis tick={{ fontSize: 10 }} stroke="rgba(148,163,184,0.6)" />
              <Tooltip
                contentStyle={{
                  backgroundColor: "rgba(15,23,42,0.95)",
                  border: "1px solid rgba(148,163,184,0.25)",
                  borderRadius: "8px",
                  fontSize: "12px",
                  color: "#f8fafc",
                }}
              />
              <Line
                type="monotone"
                dataKey="avg"
                name={`${title} (${unit})`}
                stroke={color}
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
