"use client";

import React from "react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { Info } from "lucide-react";
import type { SeverityLevel } from "@/lib/types";
import { titleCase } from "@/lib/utils";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";

export const SEVERITY_HEX: Record<SeverityLevel, string> = {
  critical: "#F43F5E",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#10B981",
  informational: "#3B82F6",
};

interface SeverityDonutProps {
  totalAlerts: number;
  bySeverity: Record<string, number>;
  onSelectSeverity: (sev: SeverityLevel) => void;
  onShowRulesInfo?: () => void;
}

const LEVELS: SeverityLevel[] = ["critical", "high", "medium", "low"];

export function SeverityDonut({
  totalAlerts,
  bySeverity,
  onSelectSeverity,
  onShowRulesInfo,
}: SeverityDonutProps) {
  const data = LEVELS.map((sev) => ({
    name: titleCase(sev),
    key: sev,
    value: bySeverity[sev] || 0,
    color: SEVERITY_HEX[sev],
  })).filter((d) => d.value > 0);

  return (
    <Card className="flex flex-col">
      <CardHeader className="pb-1">
        <CardTitle>Alerts by severity</CardTitle>
        {onShowRulesInfo && (
          <button
            type="button"
            onClick={onShowRulesInfo}
            title="How severity is calculated"
            aria-label="How severity is calculated"
            className="h-8 w-8 rounded-[8px] text-muted hover:bg-soft hover:text-ink grid place-items-center"
          >
            <Info className="h-4 w-4" />
          </button>
        )}
      </CardHeader>

      <div className="flex flex-row items-center justify-between gap-4 px-5 pb-5 pt-2 flex-1">
        <div
          className="relative w-[148px] h-[148px] sm:w-[168px] sm:h-[168px] shrink-0"
          role="img"
          aria-label={`Severity distribution across ${totalAlerts} alerts`}
        >
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data.length ? data : [{ name: "None", key: "informational", value: 1, color: "var(--border)" }]}
                dataKey="value"
                nameKey="name"
                innerRadius="68%"
                outerRadius="92%"
                paddingAngle={data.length > 1 ? 3 : 0}
                stroke="none"
                isAnimationActive={false}
                onClick={(entry) => {
                  if (entry?.key && entry.key !== "informational") {
                    onSelectSeverity(entry.key as SeverityLevel);
                  }
                }}
              >
                {(data.length ? data : [{ color: "var(--border)", key: "none" }]).map((entry, idx) => (
                  <Cell
                    key={idx}
                    fill={entry.color}
                    style={{ cursor: data.length ? "pointer" : "default" }}
                  />
                ))}
              </Pie>
              {data.length > 0 && (
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#101828",
                    border: "1px solid #263244",
                    borderRadius: "8px",
                    color: "#fff",
                    fontSize: "0.78rem",
                  }}
                />
              )}
            </PieChart>
          </ResponsiveContainer>
          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
            <strong className="text-[1.85rem] font-semibold tracking-[-0.05em] leading-tight text-ink tabular-nums">
              {totalAlerts}
            </strong>
            <small className="text-[0.78rem] text-muted">Total alerts</small>
          </div>
        </div>

        <div className="flex-1 grid gap-1.5 min-w-0">
          {LEVELS.map((sev) => {
            const count = bySeverity[sev] || 0;
            return (
              <button
                key={sev}
                type="button"
                onClick={() => onSelectSeverity(sev)}
                className="flex items-center justify-start gap-2.5 w-full rounded-[8px] px-2.5 py-2 text-[0.86rem] text-secondary hover:bg-soft hover:text-ink transition-colors min-h-[36px]"
              >
                <span
                  className="h-2.5 w-2.5 rounded-full shrink-0"
                  style={{ backgroundColor: SEVERITY_HEX[sev] }}
                  aria-hidden="true"
                />
                <span className="truncate">{titleCase(sev)}</span>
                <b className="ml-auto text-ink tabular-nums font-semibold">{count}</b>
              </button>
            );
          })}
        </div>
      </div>
    </Card>
  );
}
