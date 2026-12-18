"use client";

import React from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, Clock3 } from "lucide-react";
import type { TimelineBucket } from "@/lib/types";
import { formatUtcTime } from "@/lib/utils";
import { useTheme } from "@/components/theme-provider";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";

interface ActivityChartProps {
  timeline: TimelineBucket[];
  title?: string;
  onSelectWindow?: (fromIso: string, toIso: string) => void;
}

export function ActivityChart({
  timeline,
  title = "Login activity",
  onSelectWindow,
}: ActivityChartProps) {
  const { resolved } = useTheme();
  const isDark = resolved === "dark";
  const failColor = isDark ? "#60a5fa" : "#2563eb";
  const succColor = isDark ? "#34d399" : "#10b981";
  const gridColor = isDark ? "#263244" : "#e4e7ec";
  const axisColor = isDark ? "#94a3b8" : "#667085";

  const totalFailed = timeline.reduce((s, b) => s + b.failure, 0);
  const totalSuccess = timeline.reduce((s, b) => s + b.success, 0);

  const chartData = timeline.map((b) => ({
    ...b,
    label: formatUtcTime(b.timestamp).slice(0, 5),
  }));

  return (
    <Card className="flex flex-col">
      <CardHeader className="pb-2">
        <CardTitle>{title}</CardTitle>
        <span className="inline-flex items-center gap-1.5 text-[0.78rem] text-muted bg-soft border border-border rounded-[8px] px-2.5 py-1">
          <Clock3 className="h-3.5 w-3.5" />
          UTC windows
        </span>
      </CardHeader>

      <div className="flex items-center gap-5 px-5 text-[0.82rem] text-secondary">
        <span className="inline-flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: failColor }} aria-hidden="true" />
          Failed <b className="text-ink tabular-nums">{totalFailed}</b>
        </span>
        <span className="inline-flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: succColor }} aria-hidden="true" />
          Successful <b className="text-ink tabular-nums">{totalSuccess}</b>
        </span>
      </div>

      <div
        className="px-4 pt-3 pb-4 flex-1 min-h-[215px]"
        role="img"
        aria-label={`Login activity chart: ${totalFailed} failed and ${totalSuccess} successful events across ${timeline.length} UTC buckets.`}
      >
        {chartData.length === 0 ? (
          <div className="h-[180px] flex flex-col items-center justify-center text-muted text-[0.875rem] gap-2">
            <Activity className="h-6 w-6 opacity-60" />
            <span>No timeline buckets in current scope</span>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={190}>
            <AreaChart
              data={chartData}
              margin={{ top: 12, right: 14, left: -16, bottom: 0 }}
              onClick={(state) => {
                if (onSelectWindow && state?.activePayload?.[0]?.payload?.timestamp) {
                  const start = new Date(state.activePayload[0].payload.timestamp);
                  const end = new Date(start.getTime() + 60_000);
                  onSelectWindow(start.toISOString(), end.toISOString());
                }
              }}
            >
              <defs>
                <linearGradient id="socFailGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={failColor} stopOpacity={0.28} />
                  <stop offset="95%" stopColor={failColor} stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="socSuccGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={succColor} stopOpacity={0.26} />
                  <stop offset="95%" stopColor={succColor} stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke={gridColor} strokeDasharray="4 4" vertical={false} />
              <XAxis
                dataKey="label"
                tick={{ fill: axisColor, fontSize: 12 }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fill: axisColor, fontSize: 12 }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: isDark ? "#182233" : "#101828",
                  border: `1px solid ${isDark ? "#263244" : "#1d2939"}`,
                  borderRadius: "10px",
                  color: "#ffffff",
                  fontSize: "0.8rem",
                  boxShadow: "0 8px 24px rgba(0,0,0,0.22)",
                }}
                labelFormatter={(label) => `${label} UTC`}
              />
              <Area
                type="monotone"
                dataKey="failure"
                name="Failed"
                stroke={failColor}
                strokeWidth={2.4}
                fill="url(#socFailGrad)"
                isAnimationActive={false}
                dot={{ r: 3, fill: failColor, strokeWidth: 0 }}
                activeDot={{ r: 5, cursor: onSelectWindow ? "pointer" : "default" }}
              />
              <Area
                type="monotone"
                dataKey="success"
                name="Successful"
                stroke={succColor}
                strokeWidth={2.4}
                fill="url(#socSuccGrad)"
                isAnimationActive={false}
                dot={{ r: 3, fill: succColor, strokeWidth: 0 }}
                activeDot={{ r: 5, cursor: onSelectWindow ? "pointer" : "default" }}
              />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </Card>
  );
}
