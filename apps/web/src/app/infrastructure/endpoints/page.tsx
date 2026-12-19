"use client";

import React from "react";
import { Laptop } from "lucide-react";
import { EmptyState } from "@/components/ui/empty-state";

export default function EndpointsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Laptop className="h-5 w-5 text-primary" /> Endpoints
        </h1>
        <p className="text-sm text-muted">
          Linux and Windows endpoint collector telemetry (Phase 4.6). No personal files, passwords, screenshots, or keystrokes are ever collected.
        </p>
      </div>
      <EmptyState
        icon={<Laptop className="h-6 w-6" />}
        title="No endpoint agents connected"
        description="Register an endpoint under System → Integrations and deploy the SOCMind Collector to report device health, CPU, RAM, disk, and security event summaries."
      />
    </div>
  );
}
