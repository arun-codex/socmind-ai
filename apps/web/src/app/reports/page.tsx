"use client";

import React, { useCallback, useEffect, useState } from "react";
import { FileDown, FolderOpen, Printer } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { Alert, Incident, RedactedReport, User } from "@/lib/types";
import { formatUtcDateTime, titleCase } from "@/lib/utils";
import { IncidentDrawer } from "@/components/features/incident-drawer";
import { AlertDrawer } from "@/components/features/alert-drawer";
import { IncidentStateBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";

export default function ReportsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [focusedIncident, setFocusedIncident] = useState<Incident | null>(null);
  const [focusedAlert, setFocusedAlert] = useState<Alert | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [alRes, incRes, usrRes] = await Promise.all([
        api.listAlerts({ limit: 100 }),
        api.listIncidents({ limit: 100 }),
        api.listUsers(false, 100),
      ]);
      setAlerts(alRes.items);
      setIncidents(incRes.items);
      setUsers(usrRes.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load report center.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const exportRedactedAlertSummary = () => {
    // Redacted summary: excludes source_ip, user_ref, notes, and disposition text
    const header = "alert_id,window_start_utc,rules,severity,risk,state";
    const rows = alerts.map((a) =>
      [a.id.slice(0, 8), a.window_start, a.rule_ids.join("+"), a.severity, a.risk, a.state].join(",")
    );
    const blob = new Blob([[header, ...rows].join("\r\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "socmind-redacted-alert-summary.csv";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  const downloadIncidentJson = async (incId: string) => {
    const rep: RedactedReport = await api.getIncidentReport(incId);
    const blob = new Blob([JSON.stringify(rep, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `socmind-incident-${incId.slice(0, 8)}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  return (
    <>
      <div>
        <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
          Reports
        </h1>
        <p className="text-[0.89rem] text-muted mt-1">
          Redacted exports exclude source IPs, account aliases, free-text notes, and raw events.
        </p>
      </div>

      {error && (
        <Card className="p-4 text-danger text-[0.875rem]" role="alert">
          {error}
        </Card>
      )}

      <Card>
        <CardHeader className="flex-wrap gap-3">
          <CardTitle>Redacted alert summary</CardTitle>
          <Button
            variant="primary"
            size="sm"
            onClick={exportRedactedAlertSummary}
            disabled={alerts.length === 0}
          >
            <FileDown className="h-4 w-4" />
            Download CSV ({alerts.length} alerts)
          </Button>
        </CardHeader>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Incident reports ({incidents.length})</CardTitle>
        </CardHeader>

        {loading ? (
          <TableSkeleton rows={3} />
        ) : incidents.length === 0 ? (
          <EmptyState
            icon={<FolderOpen className="h-6 w-6" />}
            title="No incident reports available"
            description="Escalate an alert into an incident to preview or print its redacted report."
          />
        ) : (
          <div className="divide-y divide-border border-t border-border">
            {incidents.map((inc) => (
              <div
                key={inc.id}
                className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-ink">{inc.title}</div>
                  <div className="text-[0.78rem] text-muted tabular-nums">
                    Case {inc.id.slice(0, 8)} · {formatUtcDateTime(inc.created_at)}
                  </div>
                </div>
                <div className="flex items-center gap-2.5">
                  <IncidentStateBadge state={inc.state} />
                  <Button
                    size="sm"
                    variant="default"
                    onClick={() => void downloadIncidentJson(inc.id)}
                  >
                    <FileDown className="h-3.5 w-3.5" />
                    JSON
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    onClick={() => setFocusedIncident(inc)}
                  >
                    <Printer className="h-3.5 w-3.5" />
                    Preview & print
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <IncidentDrawer
        incident={focusedIncident}
        users={users}
        onClose={() => setFocusedIncident(null)}
        onUpdated={(u) => {
          setFocusedIncident(u);
          setIncidents((prev) => prev.map((x) => (x.id === u.id ? u : x)));
        }}
        onInspectAlert={(a) => setFocusedAlert(a)}
      />

      <AlertDrawer
        alert={focusedAlert}
        users={users}
        onClose={() => setFocusedAlert(null)}
        onUpdated={(u) => setFocusedAlert(u)}
      />
    </>
  );
}
