"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { CheckCircle2, Clock3, FileSpreadsheet, Loader2, Upload, XCircle } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { ImportJob } from "@/lib/types";
import { useAuth } from "@/components/auth-provider";
import { ImportDialog } from "@/components/features/import-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";

export default function ImportsPage() {
  const { isOnline, setSelectedImportId } = useAuth();
  const [imports, setImports] = useState<ImportJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);

  const loadImports = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listImports(50);
      setImports(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load imports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadImports();
  }, [loadImports]);

  const stateBadge = (state: ImportJob["state"]) => {
    if (state === "complete") {
      return (
        <span className="inline-flex items-center gap-1.5 text-success font-medium text-[0.84rem]">
          <CheckCircle2 className="h-4 w-4" /> Complete
        </span>
      );
    }
    if (state === "failed") {
      return (
        <span className="inline-flex items-center gap-1.5 text-danger font-medium text-[0.84rem]">
          <XCircle className="h-4 w-4" /> Failed
        </span>
      );
    }
    if (state === "running") {
      return (
        <span className="inline-flex items-center gap-1.5 text-primary font-medium text-[0.84rem]">
          <Loader2 className="h-4 w-4 animate-spin" /> Running
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 text-amber font-medium text-[0.84rem]">
        <Clock3 className="h-4 w-4" /> Queued
      </span>
    );
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
            Imports
          </h1>
          <p className="text-[0.89rem] text-muted mt-1">
            Upload synthetic UTF-8 CSV or JSON batches, inspect validation rules, and track worker progress.
          </p>
        </div>
        <Button variant="primary" onClick={() => setDialogOpen(true)} disabled={!isOnline}>
          <Upload className="h-4 w-4" />
          Upload batch
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Submitted batches ({imports.length})</CardTitle>
          <Button variant="default" size="sm" onClick={() => void loadImports()}>
            Refresh
          </Button>
        </CardHeader>

        {error && (
          <div className="px-5 pb-4 text-danger text-[0.875rem]" role="alert">
            {error}
          </div>
        )}

        {loading ? (
          <TableSkeleton rows={3} />
        ) : imports.length === 0 ? (
          <EmptyState
            icon={<FileSpreadsheet className="h-6 w-6" />}
            title="No batches submitted yet"
            description="Submit demo.csv or your own synthetic authentication CSV/JSON file to run the detection pipeline."
            action={
              <Button variant="primary" onClick={() => setDialogOpen(true)} disabled={!isOnline}>
                <Upload className="h-4 w-4" />
                Upload first batch
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[0.875rem] text-secondary">
              <thead>
                <tr className="bg-soft text-[0.78rem] font-semibold text-muted border-y border-border">
                  <th className="py-2.5 pl-5 pr-3">Import ID</th>
                  <th className="py-2.5 px-3">State</th>
                  <th className="py-2.5 px-3">Accepted events</th>
                  <th className="py-2.5 px-3">Worker attempts</th>
                  <th className="py-2.5 px-3">Error code</th>
                  <th className="py-2.5 pr-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {imports.map((imp) => (
                  <tr key={imp.id} className="border-b border-border last:border-b-0">
                    <td className="py-3.5 pl-5 pr-3 font-medium text-ink tabular-nums">
                      {imp.id.slice(0, 12)}…
                    </td>
                    <td className="py-3.5 px-3">{stateBadge(imp.state)}</td>
                    <td className="py-3.5 px-3 tabular-nums">{imp.accepted}</td>
                    <td className="py-3.5 px-3 tabular-nums">{imp.attempts} / 3</td>
                    <td className="py-3.5 px-3 text-muted">{imp.error_code || "—"}</td>
                    <td className="py-3.5 pr-5 text-right space-x-3">
                      <Link
                        href={`/alerts?import_id=${imp.id}`}
                        onClick={() => setSelectedImportId(imp.id)}
                        className="text-primary font-semibold hover:underline"
                      >
                        Filtered queue
                      </Link>
                      <Link
                        href={`/events?import_id=${imp.id}`}
                        className="text-secondary font-medium hover:underline"
                      >
                        Events
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Input contract reference</CardTitle>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-[0.84rem] border-collapse">
            <thead>
              <tr className="text-muted border-b border-border">
                <th className="py-2 pr-4">Field</th>
                <th className="py-2 pr-4">Example</th>
                <th className="py-2">Validation rule</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-secondary">
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-ink">event_ref</td>
                <td className="py-2.5 pr-4 tabular-nums">e10-01</td>
                <td className="py-2.5">1–64 ASCII letters, digits, underscores or hyphens; unique within file.</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-ink">occurred_at</td>
                <td className="py-2.5 pr-4 tabular-nums">2026-12-01T09:00:05Z</td>
                <td className="py-2.5">ISO-8601 timestamp with explicit timezone; converted to UTC.</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-ink">source_ip</td>
                <td className="py-2.5 pr-4 tabular-nums">192.0.2.10</td>
                <td className="py-2.5">Single IPv4 or IPv6 address without CIDR prefix.</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-ink">user_ref</td>
                <td className="py-2.5 pr-4 tabular-nums">u10</td>
                <td className="py-2.5">Synthetic account alias (1–64 safe characters, no PII).</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-ink">asset_ref</td>
                <td className="py-2.5 pr-4">payroll</td>
                <td className="py-2.5">Must match seeded catalog: payroll (critical) or portal (ordinary).</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-ink">outcome</td>
                <td className="py-2.5 pr-4">failure</td>
                <td className="py-2.5">Lowercase &quot;failure&quot; or &quot;success&quot; only.</td>
              </tr>
            </tbody>
          </table>
        </CardContent>
      </Card>

      <ImportDialog
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        onImportComplete={(id) => {
          setSelectedImportId(id);
          void loadImports();
        }}
      />
    </>
  );
}
