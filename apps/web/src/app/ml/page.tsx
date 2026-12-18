"use client";

import React, { useEffect, useState } from "react";
import { FlaskConical, ShieldCheck, TriangleAlert } from "lucide-react";
import { api } from "@/lib/api";
import type { MLStatus } from "@/lib/types";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

interface EvalReport {
  generated_at: string;
  dataset_manifest: {
    seed: number;
    total_batches: number;
    train_batches: number;
    validation_batches: number;
    test_batches: number;
    excluded_mixed_label_windows: number;
    total_candidate_alerts: number;
  };
  validation_comparison: {
    rules_only: ModelMetrics;
    logistic_regression: ModelMetrics;
    random_forest: ModelMetrics;
  };
  promotion_decision: {
    selected_model: string | null;
    promoted: boolean;
    reason: string;
    min_precision_at_10_gain: number;
    validation_gain: number;
  };
  held_out_test?: {
    rules_only: ModelMetrics;
    selected_hybrid?: ModelMetrics;
  };
}

interface ModelMetrics {
  mean_precision_at_10: number;
  mean_high_impact_top_10: number;
  average_precision: number;
  f1: number;
  precision: number;
  recall: number;
  tie_rate: number;
}

export default function MlEvaluationPage() {
  const [mlStatus, setMlStatus] = useState<MLStatus | null>(null);
  const [report, setReport] = useState<EvalReport | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.getMlStatus().catch(() => null),
      fetch("/ml/evaluation_summary.json")
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
    ]).then(([status, evalJson]) => {
      setMlStatus(status);
      setReport(evalJson);
      setLoading(false);
    });
  }, []);

  return (
    <>
      <div>
        <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
          ML evaluation & model governance
        </h1>
        <p className="text-[0.89rem] text-muted mt-1">
          Offline scikit-learn comparison (Logistic Regression vs Random Forest) against the frozen rules-only baseline.
        </p>
      </div>

      {/* Live Runtime Status */}
      <Card>
        <CardHeader>
          <CardTitle>Live inference configuration</CardTitle>
          <span className="text-[0.8rem] font-semibold px-2.5 py-1 rounded-[7px] bg-soft border border-border text-secondary">
            Feature schema {mlStatus?.feature_version || "v1"}
          </span>
        </CardHeader>
        <CardContent className="text-[0.875rem] text-secondary space-y-2">
          <div className="flex items-center gap-2 font-semibold text-ink">
            {mlStatus?.available ? (
              <ShieldCheck className="h-4 w-4 text-success" />
            ) : (
              <TriangleAlert className="h-4 w-4 text-amber" />
            )}
            Mode: {mlStatus ? mlStatus.mode.replace("_", " ").toUpperCase() : "Checking…"}
          </div>
          <p className="text-muted">
            {mlStatus?.reason ||
              (mlStatus?.available
                ? `Active artifact: ${mlStatus.model_version} (SHA-256 verified: ${mlStatus.artifact_sha256})`
                : "Rules-only fallback active. No model values are fabricated.")}
          </p>
        </CardContent>
      </Card>

      {!loading && !report ? (
        <Card className="p-6">
          <EmptyState
            icon={<FlaskConical className="h-6 w-6" />}
            title="Offline evaluation artifact not generated yet"
            description="Run the reproducible scikit-learn pipeline in ml/run_experiment.py to generate measured Precision@10, Average Precision, and promotion gate results."
          />
        </Card>
      ) : (
        report && (
          <>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
              <Card className="p-5 space-y-1">
                <div className="text-[0.8rem] text-muted">Dataset partitions</div>
                <div className="text-[1.45rem] font-semibold text-ink tabular-nums">
                  {report.dataset_manifest.train_batches} / {report.dataset_manifest.validation_batches} /{" "}
                  {report.dataset_manifest.test_batches}
                </div>
                <div className="text-[0.78rem] text-secondary">
                  Train / Validation / Held-out test batches ({report.dataset_manifest.total_candidate_alerts} alerts)
                </div>
              </Card>

              <Card className="p-5 space-y-1">
                <div className="text-[0.8rem] text-muted">Validation P@10 gain</div>
                <div className="text-[1.45rem] font-semibold text-ink tabular-nums">
                  {report.promotion_decision.validation_gain >= 0 ? "+" : ""}
                  {report.promotion_decision.validation_gain.toFixed(4)}
                </div>
                <div className="text-[0.78rem] text-secondary">
                  Gate requires ≥ +{report.promotion_decision.min_precision_at_10_gain.toFixed(2)} without critical drop
                </div>
              </Card>

              <Card className="p-5 space-y-1">
                <div className="text-[0.8rem] text-muted">Promotion decision</div>
                <div className="text-[1.45rem] font-semibold text-ink">
                  {report.promotion_decision.promoted
                    ? `Promoted (${report.promotion_decision.selected_model})`
                    : "Kept Rules-Only"}
                </div>
                <div className="text-[0.78rem] text-secondary">{report.promotion_decision.reason}</div>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Validation ranking comparison (6 unseen batches)</CardTitle>
              </CardHeader>
              <CardContent className="overflow-x-auto">
                <table className="w-full text-left text-[0.86rem] border-collapse">
                  <thead>
                    <tr className="bg-soft text-muted text-[0.78rem] border-y border-border">
                      <th className="py-2.5 px-3">Queue strategy</th>
                      <th className="py-2.5 px-3">Mean Precision@10</th>
                      <th className="py-2.5 px-3">High-impact Top-10</th>
                      <th className="py-2.5 px-3">Average Precision</th>
                      <th className="py-2.5 px-3">F1 (val threshold)</th>
                      <th className="py-2.5 px-3">Tie rate</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border tabular-nums">
                    {(
                      [
                        ["Rules-only baseline", report.validation_comparison.rules_only],
                        ["Hybrid + Logistic Regression", report.validation_comparison.logistic_regression],
                        ["Hybrid + Random Forest", report.validation_comparison.random_forest],
                      ] as const
                    ).map(([label, m]) => (
                      <tr key={label}>
                        <td className="py-3 px-3 font-semibold text-ink">{label}</td>
                        <td className="py-3 px-3">{m.mean_precision_at_10.toFixed(4)}</td>
                        <td className="py-3 px-3">{m.mean_high_impact_top_10.toFixed(2)}</td>
                        <td className="py-3 px-3">{m.average_precision.toFixed(4)}</td>
                        <td className="py-3 px-3">{m.f1.toFixed(4)}</td>
                        <td className="py-3 px-3">{(m.tie_rate * 100).toFixed(1)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          </>
        )
      )}
    </>
  );
}
