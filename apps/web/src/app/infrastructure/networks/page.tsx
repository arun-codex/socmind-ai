"use client";

import React from "react";
import { Wifi } from "lucide-react";
import { EmptyState } from "@/components/ui/empty-state";

export default function NetworksPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Wifi className="h-5 w-5 text-primary" /> Wi-Fi &amp; Networks
        </h1>
        <p className="text-sm text-muted">
          Authorized router API, SNMPv3, or local network collector integration (Phase 4.5).
        </p>
      </div>
      <EmptyState
        icon={<Wifi className="h-6 w-6" />}
        title="No router or network collector configured"
        description="No simulated devices or traffic counts are displayed. Connect an authorized router integration or local network collector to populate connected devices, availability, and throughput."
      />
    </div>
  );
}
