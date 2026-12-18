import React from "react";
import {
  Ban,
  CircleCheck,
  CircleDot,
  Clock3,
  FolderOpen,
} from "lucide-react";
import type { AlertState, IncidentState, SeverityLevel } from "@/lib/types";
import { cn, titleCase } from "@/lib/utils";

const SEVERITY_STYLES: Record<SeverityLevel, { colorVar: string; hex: string }> = {
  critical: { colorVar: "var(--red)", hex: "#f34f64" },
  high: { colorVar: "var(--orange)", hex: "#ff8946" },
  medium: { colorVar: "var(--amber)", hex: "#f7b933" },
  low: { colorVar: "var(--success)", hex: "#47bda7" },
  informational: { colorVar: "var(--muted)", hex: "#94a5c1" },
};

export const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: "#f34f64",
  high: "#ff8946",
  medium: "#f7b933",
  low: "#47bda7",
  informational: "#94a5c1",
};

export function SeverityBadge({ severity, className }: { severity: SeverityLevel; className?: string }) {
  const cfg = SEVERITY_STYLES[severity] || SEVERITY_STYLES.informational;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[7px] px-2.5 py-1 text-[0.78rem] font-semibold whitespace-nowrap",
        className
      )}
      style={{
        color: cfg.colorVar,
        backgroundColor: `color-mix(in srgb, ${cfg.colorVar} 10%, var(--surface))`,
      }}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {titleCase(severity)}
    </span>
  );
}

const ALERT_STATE_META: Record<AlertState, { icon: React.ComponentType<{ className?: string }>; color: string }> = {
  new: { icon: CircleDot, color: "var(--blue)" },
  investigating: { icon: Clock3, color: "var(--amber)" },
  escalated: { icon: FolderOpen, color: "var(--orange)" },
  resolved: { icon: CircleCheck, color: "var(--success)" },
  false_positive: { icon: Ban, color: "var(--muted)" },
};

export function AlertStateBadge({ state }: { state: AlertState }) {
  const meta = ALERT_STATE_META[state] || ALERT_STATE_META.new;
  const Icon = meta.icon;
  return (
    <span className="inline-flex items-center gap-1.5 text-[0.84rem] font-medium whitespace-nowrap text-secondary">
      <span style={{ color: meta.color }} className="inline-flex">
        <Icon className="h-4 w-4" />
      </span>
      {titleCase(state)}
    </span>
  );
}

const INCIDENT_STATE_META: Record<IncidentState, { icon: React.ComponentType<{ className?: string }>; color: string }> = {
  open: { icon: CircleDot, color: "var(--blue)" },
  investigating: { icon: Clock3, color: "var(--amber)" },
  closed: { icon: CircleCheck, color: "var(--success)" },
};

export function IncidentStateBadge({ state }: { state: IncidentState }) {
  const meta = INCIDENT_STATE_META[state] || INCIDENT_STATE_META.open;
  const Icon = meta.icon;
  return (
    <span className="inline-flex items-center gap-1.5 text-[0.84rem] font-medium whitespace-nowrap text-secondary">
      <span style={{ color: meta.color }} className="inline-flex">
        <Icon className="h-4 w-4" />
      </span>
      {titleCase(state)}
    </span>
  );
}

export function RiskGauge({ risk, severity }: { risk: number; severity: SeverityLevel }) {
  const color = SEVERITY_COLORS[severity] || SEVERITY_COLORS.informational;
  return (
    <div className="inline-flex items-center gap-2.5 font-semibold text-ink tabular-nums">
      <div className="segmented-gauge" aria-hidden="true">
        <span className="block h-full transition-all" style={{ width: `${risk}%`, backgroundColor: color }} />
      </div>
      <span>{risk}</span>
    </div>
  );
}
