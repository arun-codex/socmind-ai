"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Check, Download, Logs, X } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { EventRecord, ImportJob } from "@/lib/types";
import { formatUtcDateTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";

function EventsContent() {
  const searchParams = useSearchParams();
  const { selectedImportId } = useAuth();
  const { dataMode } = useSocStore();
  const [importFilter, setImportFilter] = useState(
    searchParams.get("import_id") || selectedImportId || ""
  );
  const [outcomeFilter, setOutcomeFilter] = useState<"" | "failure" | "success">("");
  const [imports, setImports] = useState<ImportJob[]>([]);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [evRes, impRes] = await Promise.all([
        api.listEvents({
          import_id: importFilter || undefined,
          data_mode: dataMode,
          outcome: outcomeFilter || undefined,
          limit: 50,
        }),
        api.listImports(50),
      ]);
      setEvents(evRes.items);
      setNextCursor(evRes.next_cursor);
      setImports(impRes.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load events.");
    } finally {
      setLoading(false);
    }
  }, [importFilter, dataMode, outcomeFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const handleLoadMore = async () => {
    if (!nextCursor) return;
    setLoadingMore(true);
    try {
      const res = await api.listEvents({
        import_id: importFilter || undefined,
        data_mode: dataMode,
        outcome: outcomeFilter || undefined,
        cursor: nextCursor,
        limit: 50,
      });
      setEvents((prev) => [...prev, ...res.items]);
      setNextCursor(res.next_cursor);
    } finally {
      setLoadingMore(false);
    }
  };

  const handleExportCsv = () => {
    const header = "event_ref,occurred_at,source_ip,user_ref,asset_ref,outcome";
    const lines = events.map((e) =>
      [e.event_ref, e.occurred_at, e.source_ip, e.user_ref, e.asset_ref, e.outcome].join(",")
    );
    const blob = new Blob([[header, ...lines].join("\r\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "socmind-events.csv";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  return (
    <>
      <div>
        <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
          Event logs
        </h1>
        <p className="text-[0.89rem] text-muted mt-1">
          Normalized authentication events stored in UTC with synthetic aliases.
        </p>
      </div>

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div className="flex items-center gap-2.5">
            <CardTitle>Normalized events ({events.length})</CardTitle>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by import"
              value={importFilter}
              onChange={(e) => setImportFilter(e.target.value)}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">All imports</option>
              {imports.map((imp) => (
                <option key={imp.id} value={imp.id}>
                  Batch {imp.id.slice(0, 8)} ({imp.accepted})
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by outcome"
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value as "" | "failure" | "success")}
              className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
            >
              <option value="">All outcomes</option>
              <option value="failure">Failure</option>
              <option value="success">Success</option>
            </select>

            <Button variant="default" size="sm" onClick={handleExportCsv} disabled={events.length === 0}>
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </Button>
          </div>
        </CardHeader>

        {error && (
          <div className="px-5 pb-4 text-danger text-[0.875rem]" role="alert">
            {error}
          </div>
        )}

        {loading ? (
          <TableSkeleton rows={6} />
        ) : events.length === 0 ? (
          <EmptyState
            icon={<Logs className="h-6 w-6" />}
            title="No events to display"
            description="Import a synthetic login batch or adjust the active outcome filter."
          />
        ) : (
          <>
            <div className="divide-y divide-border border-t border-border">
              {events.map((ev) => (
                <div
                  key={`${ev.event_ref}-${ev.occurred_at}`}
                  className="grid grid-cols-[auto_1fr_auto] items-center gap-3.5 px-5 py-3 text-[0.86rem]"
                >
                  <span
                    className="h-8 w-8 rounded-[9px] grid place-items-center shrink-0"
                    style={{
                      color: ev.outcome === "failure" ? "var(--red)" : "var(--success)",
                      backgroundColor:
                        ev.outcome === "failure"
                          ? "color-mix(in srgb, var(--red) 10%, var(--surface))"
                          : "color-mix(in srgb, var(--success) 10%, var(--surface))",
                    }}
                  >
                    {ev.outcome === "failure" ? <X className="h-4 w-4" /> : <Check className="h-4 w-4" />}
                  </span>
                  <div className="min-w-0">
                    <div className="font-semibold text-ink truncate">
                      {titleCase(ev.outcome)} · {ev.user_ref}
                    </div>
                    <div className="text-[0.78rem] text-muted truncate tabular-nums">
                      {ev.source_ip} · {ev.asset_ref}
                    </div>
                  </div>
                  <div className="text-right tabular-nums">
                    <div className="text-[0.82rem] font-medium text-secondary">
                      {formatUtcDateTime(ev.occurred_at)}
                    </div>
                    <div className="text-[0.75rem] text-muted">{ev.event_ref}</div>
                  </div>
                </div>
              ))}
            </div>

            {nextCursor && (
              <div className="p-4 border-t border-border flex justify-center">
                <Button variant="default" size="sm" onClick={handleLoadMore} disabled={loadingMore}>
                  {loadingMore ? "Loading…" : "Load more events"}
                </Button>
              </div>
            )}
          </>
        )}
      </Card>
    </>
  );
}

export default function EventsPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={5} />}>
      <EventsContent />
    </Suspense>
  );
}
