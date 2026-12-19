"use client";

import React, { useEffect, useState } from "react";
import { Card } from "@/components/ui/card";

interface BenchmarkRow {
  metric: string;
  p35_value: string;
  target: string;
  p36_value: string;
  notes: string;
}

const DEFAULT_ROWS: BenchmarkRow[] = [
  {
    metric: "Bulk ingestion (100,000 events)",
    p35_value: "372.89 EPS (268.18 s)",
    target: "100+ processed EPS",
    p36_value: "Unmeasured",
    notes: "100 batches of 1,000 events through Caddy HTTPS against PostgreSQL 16.",
  },
  {
    metric: "Sustained intake (contended)",
    p35_value: "28.86 EPS (sequential)",
    target: "≥100 processed EPS (paced)",
    p36_value: "Unmeasured",
    notes: "Phase 3.5 used 1 sequential 10-event producer. Phase 3.6 schedules 11x10=110 EPS paced arrivals.",
  },
  {
    metric: "Monitoring delivery latency",
    p35_value: "667.47 ms P95 (SSE receipt)",
    target: "<2 s visible browser P95",
    p36_value: "Unmeasured",
    notes: "Phase 3.5 measured sender-to-SSE receipt (17,320 samples = 2 clients x 8,660 events).",
  },
  {
    metric: "Read latency (141k rows, isolated)",
    p35_value: "48.08–347.00 ms P95",
    target: "<500 ms P95 per route",
    p36_value: "Unmeasured",
    notes: "6 authenticated routes (100 samples each) after SQL GROUP BY and GROUPING SETS optimization.",
  },
  {
    metric: "Read latency (contended w/ 5 readers)",
    p35_value: "725–818 ms P50 (1.50–1.81 s P95)",
    target: "<500 ms P95 per route",
    p36_value: "Unmeasured",
    notes: "Recorded under simultaneous load on 1-worker Uvicorn inside 2-vCPU WSL2 VM.",
  },
  {
    metric: "Copilot evaluation",
    p35_value: "20 / 20 deterministic",
    target: "30+ deterministic + real model gate",
    p36_value: "Unmeasured",
    notes: "Real local Ollama inference remains blocked without approved install/model download.",
  },
];

export default function BenchmarksPage() {
  const [p36Meta, setP36Meta] = useState<{ run_id?: string; date?: string; rows?: BenchmarkRow[] } | null>(null);

  useEffect(() => {
    fetch("/benchmarks/p36_summary.json", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setP36Meta(d);
      })
      .catch(() => {});
  }, []);

  const rows = p36Meta?.rows || DEFAULT_ROWS;

  return (
    <div className="space-y-5">
      <div>
        <div className="flex items-center gap-2.5 flex-wrap">
          <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
            Benchmarks
          </h1>
          <span className="px-2.5 py-0.5 rounded-full text-[0.75rem] font-semibold bg-soft border border-border text-secondary">
            Historical dated report · Separate from live metrics
          </span>
        </div>
        <p className="text-[0.875rem] text-muted mt-1">
          Reported Phase 3.5 baseline (run_20261218_210845 · 18 Dec 2026) compared against Phase 3.6 engineering targets.
        </p>
      </div>

      <Card className="p-5 sm:p-6 divide-y divide-border">
        {rows.map((r) => (
          <div
            key={r.metric}
            className="py-4 first:pt-0 last:pb-0 grid grid-cols-1 md:grid-cols-[1.1fr_1fr_1fr_1.4fr] gap-3 items-center"
          >
            <div>
              <div className="text-[0.76rem] text-muted">{r.metric}</div>
              <div className="text-[1.02rem] font-semibold text-ink tabular-nums mt-0.5">{r.p35_value}</div>
              <div className="text-[0.72rem] text-muted">Phase 3.5 (reported)</div>
            </div>
            <div>
              <div className="text-[0.74rem] text-muted">Phase 3.6 Target</div>
              <div className="text-[0.95rem] font-semibold text-primary tabular-nums mt-0.5">{r.target}</div>
            </div>
            <div>
              <div className="text-[0.74rem] text-muted">
                Phase 3.6 Measured {p36Meta?.run_id ? `(${p36Meta.run_id})` : ""}
              </div>
              <div className="text-[0.95rem] font-semibold text-ink tabular-nums mt-0.5">{r.p36_value}</div>
            </div>
            <p className="text-[0.83rem] text-secondary">{r.notes}</p>
          </div>
        ))}
      </Card>

      <Card className="p-5 sm:p-6 space-y-2">
        <h2 className="text-[1.08rem] font-semibold text-ink">Why Phase 3.5 event counts differed by 2,180</h2>
        <p className="text-[0.88rem] text-secondary leading-relaxed">
          In run <code className="bg-soft px-1 py-0.5 rounded">run_20261218_210845</code>,{" "}
          <b>10,840</b> PostgreSQL rows reconciled exactly with{" "}
          <b>2,180 warmup events</b> (30.0 s) plus <b>8,660 sustained events</b> (300.08 s). Each SSE subscriber matched
          all <b>8,660</b> sustained events (producing <b>17,320</b> timing samples across 2 subscribers). Because raw
          per-event ID arrays were not archived in Phase 3.5, Phase 3.6 logs separate generated, scheduled, sent,
          acknowledged, committed, detection-complete, delivered, and rendered cohorts.
        </p>
      </Card>
    </div>
  );
}
