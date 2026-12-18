"use client";

import React, { useState } from "react";
import { AlertTriangle, CheckCircle2, CloudUpload, Download, Loader2, Play } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { ImportJob } from "@/lib/types";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Modal } from "@/components/ui/dialog";
import { useToast } from "@/components/ui/toast";

interface ImportDialogProps {
  open: boolean;
  onClose: () => void;
  onImportComplete: (importId: string) => void;
}

export function ImportDialog({ open, onClose, onImportComplete }: ImportDialogProps) {
  const { isOnline } = useAuth();
  const { notify } = useToast();
  const [busy, setBusy] = useState(false);
  const [job, setJob] = useState<ImportJob | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [rowErrors, setRowErrors] = useState<Array<{ row?: number; field?: string; message: string }>>([]);

  const pollJob = async (jobId: string) => {
    for (let i = 0; i < 40; i++) {
      const current = await api.getImport(jobId);
      setJob(current);
      if (current.state === "complete") {
        notify(`Batch complete: ${current.accepted} events analyzed`);
        onImportComplete(current.id);
        return;
      }
      if (current.state === "failed") {
        setErrorMsg(`Processing failed (${current.error_code || "WORKER_ERROR"}).`);
        return;
      }
      await new Promise((r) => setTimeout(r, 750));
    }
    setErrorMsg("Import is still queued. Ensure the Python worker process is running, then check the Imports page.");
  };

  const submitFile = async (file: File) => {
    setErrorMsg(null);
    setRowErrors([]);
    setJob(null);
    setBusy(true);
    try {
      const { status, job: created } = await api.uploadImport(file);
      setJob(created);
      if (status === 200 && created.state === "complete") {
        notify("Identical file bytes already imported — showing existing batch");
        onImportComplete(created.id);
        onClose();
        return;
      }
      await pollJob(created.id);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.message);
        setRowErrors(err.rows || []);
      } else {
        setErrorMsg("Upload failed due to a network error.");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleLoadDemo = async () => {
    try {
      const res = await fetch("/samples/demo.csv");
      const text = await res.text();
      const file = new File([text], "demo.csv", { type: "text/csv" });
      await submitFile(file);
    } catch {
      setErrorMsg("Could not load bundled demo.csv fixture.");
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="Import authentication logs">
      <div className="p-5 space-y-4">
        <p className="text-[0.875rem] text-secondary">
          Upload a UTF-8 CSV or JSON array (1 to 10,000 events, max 5 MiB). Every row is validated
          before writing to PostgreSQL. Identical byte digests return the existing batch idempotently.
        </p>

        <label className="block border-[1.5px] border-dashed border-primary/45 rounded-[12px] bg-pale text-center px-4 py-7 cursor-pointer hover:bg-tint/60 transition-colors">
          <CloudUpload className="h-8 w-8 text-primary mx-auto mb-2" />
          <div className="font-semibold text-ink text-[0.92rem]">Choose a CSV or JSON log file</div>
          <div className="text-[0.8rem] text-muted mt-1">
            Fields: event_ref, occurred_at, source_ip, user_ref, asset_ref, outcome
          </div>
          <input
            type="file"
            accept=".csv,.json,text/csv,application/json"
            disabled={busy || !isOnline}
            className="mt-3 block mx-auto text-[0.82rem] text-secondary max-w-full"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void submitFile(f);
            }}
          />
        </label>

        {job && (
          <div className="rounded-[12px] bg-soft border border-border p-3.5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              {job.state === "complete" ? (
                <CheckCircle2 className="h-5 w-5 text-success shrink-0" />
              ) : (
                <Loader2 className="h-5 w-5 text-primary animate-spin shrink-0" />
              )}
              <div>
                <div className="text-[0.875rem] font-semibold text-ink">
                  Batch {job.id.slice(0, 8)} · {job.state}
                </div>
                <div className="text-[0.78rem] text-muted">
                  {job.accepted} accepted events · Attempt {job.attempts}
                </div>
              </div>
            </div>
            {job.state === "complete" && (
              <Button
                variant="primary"
                size="sm"
                onClick={() => {
                  onImportComplete(job.id);
                  onClose();
                }}
              >
                View alerts
              </Button>
            )}
          </div>
        )}

        {errorMsg && (
          <div
            role="alert"
            className="rounded-[12px] border border-[color-mix(in_srgb,var(--red)_35%,var(--border))] bg-[color-mix(in_srgb,var(--red)_8%,var(--surface))] p-3.5 space-y-2"
          >
            <div className="flex items-start gap-2 text-[0.875rem] font-medium text-danger">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
            {rowErrors.length > 0 && (
              <ul className="text-[0.8rem] text-secondary space-y-1 pl-6 list-disc max-h-40 overflow-y-auto">
                {rowErrors.map((r, i) => (
                  <li key={i}>
                    Row {r.row ?? "?"} ({r.field || "field"}): {r.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <Button
            variant="primary"
            onClick={handleLoadDemo}
            disabled={busy || !isOnline}
          >
            <Play className="h-4 w-4" />
            Import demo.csv (43 events)
          </Button>
          <a
            href="/samples/demo.csv"
            download="demo.csv"
            className="inline-flex items-center gap-2 min-h-[40px] px-3.5 rounded-[9px] border border-border bg-surface text-secondary hover:bg-soft hover:text-ink text-[0.875rem] font-medium"
          >
            <Download className="h-4 w-4" />
            Download demo.csv
          </a>
        </div>
      </div>
    </Modal>
  );
}
