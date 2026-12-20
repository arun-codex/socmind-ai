"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ChevronRight, FolderKanban, FolderOpen, ShieldAlert } from "lucide-react";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { ApiError, api } from "@/lib/api";
import type { Alert, Incident, IncidentState, User } from "@/lib/types";
import { formatUtcDateTime } from "@/lib/utils";
import { useSocStore } from "@/store/use-soc-store";
import { AlertDrawer } from "@/components/features/alert-drawer";
import { IncidentDrawer } from "@/components/features/incident-drawer";
import { IncidentStateBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";

function IncidentsContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const inspectId = searchParams.get("inspect") || "";
  const { dataMode } = useSocStore();

  const [stateFilter, setStateFilter] = useState<IncidentState | "">("");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [focusedIncident, setFocusedIncident] = useState<Incident | null>(null);
  const [focusedAlert, setFocusedAlert] = useState<Alert | null>(null);

  const userMap = Object.fromEntries(users.map((u) => [u.id, u]));

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [incRes, usrRes] = await Promise.all([
        api.listIncidents({ state: stateFilter || undefined, data_mode: dataMode, limit: 50 }),
        api.listUsers(false, 100),
      ]);
      setIncidents(incRes.items);
      setUsers(usrRes.items);

      if (inspectId) {
        const match = incRes.items.find((i) => i.id === inspectId);
        if (match) setFocusedIncident(match);
        else {
          try {
            setFocusedIncident(await api.getIncident(inspectId));
          } catch {
            // ignore
          }
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load incidents.");
    } finally {
      setLoading(false);
    }
  }, [stateFilter, dataMode, inspectId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);
  useInfraStream((event) => {
    if (event.type === "edge_intel_alert" && event.data_mode === dataMode) void loadData();
  }, dataMode === "live");

  return (
    <>
      <div>
        <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
          Incidents
        </h1>
        <p className="text-[0.89rem] text-muted mt-1">
          Cases created from escalated alerts. Resolve all linked alerts before closing a case.
        </p>
      </div>

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div className="flex items-center gap-2.5">
            <CardTitle>Incident register</CardTitle>
            <span className="min-w-[24px] h-[22px] leading-[20px] rounded-[6px] text-center text-[0.76rem] px-1.5 bg-soft border border-border text-secondary font-semibold tabular-nums">
              {incidents.length}
            </span>
          </div>
          <select
            aria-label="Filter incidents by state"
            value={stateFilter}
            onChange={(e) => setStateFilter(e.target.value as IncidentState | "")}
            className="min-h-[36px] rounded-[8px] border border-border bg-surface px-2.5 text-[0.82rem] text-secondary"
          >
            <option value="">All states</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="closed">Closed</option>
          </select>
        </CardHeader>

        {error && (
          <div className="px-5 pb-4 text-danger text-[0.875rem]" role="alert">
            {error}
          </div>
        )}

        {loading ? (
          <TableSkeleton rows={4} />
        ) : incidents.length === 0 ? (
          <EmptyState
            icon={<FolderKanban className="h-6 w-6" />}
            title="No incidents yet"
            description="Claim an alert in the priority queue and escalate it to open an investigation case."
            action={
              <Button variant="primary" onClick={() => router.push("/alerts")}>
                <ShieldAlert className="h-4 w-4" />
                Review alerts
              </Button>
            }
          />
        ) : (
          <div className="divide-y divide-border border-t border-border">
            {incidents.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => setFocusedIncident(inc)}
                className="w-full flex items-center justify-between gap-4 px-5 py-4 text-left hover:bg-pale transition-colors"
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  <span className="h-10 w-10 rounded-[10px] bg-pale text-primary grid place-items-center shrink-0">
                    <FolderOpen className="h-5 w-5" />
                  </span>
                  <div className="min-w-0">
                    <div className="font-semibold text-ink text-[0.95rem] truncate">{inc.title}</div>
                    <div className="text-[0.8rem] text-muted mt-0.5 tabular-nums">
                      Case {inc.id.slice(0, 8)} · Owner{" "}
                      {userMap[inc.owner_id]?.handle || inc.owner_id.slice(0, 8)} ·{" "}
                      {formatUtcDateTime(inc.created_at)}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <IncidentStateBadge state={inc.state} />
                  <ChevronRight className="h-4 w-4 text-muted" />
                </div>
              </button>
            ))}
          </div>
        )}
      </Card>

      <IncidentDrawer
        incident={focusedIncident}
        users={users}
        onClose={() => {
          setFocusedIncident(null);
          if (inspectId) router.replace("/incidents");
        }}
        onUpdated={(updated) => {
          setFocusedIncident(updated);
          setIncidents((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
        }}
        onInspectAlert={(alert) => setFocusedAlert(alert)}
      />

      <AlertDrawer
        alert={focusedAlert}
        users={users}
        onClose={() => setFocusedAlert(null)}
        onUpdated={(updated) => {
          setFocusedAlert(updated);
          if (focusedIncident) {
            setFocusedIncident({ ...focusedIncident });
          }
        }}
      />
    </>
  );
}

export default function IncidentsPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={4} />}>
      <IncidentsContent />
    </Suspense>
  );
}
