"use client";

import React from "react";
import { CopilotWorkspace } from "@/components/features/copilot-panel";
import { Card } from "@/components/ui/card";

export default function CopilotPage() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-[1.6rem] sm:text-[1.9rem] font-semibold tracking-[-0.04em] text-ink">
          SOCMind Copilot
        </h1>
        <p className="text-[0.875rem] text-muted mt-1">
          Context-aware AI assistant grounded strictly in authorized security records with deterministic fallback.
        </p>
      </div>
      <Card className="h-[calc(100dvh-200px)] min-h-[520px] overflow-hidden">
        <CopilotWorkspace />
      </Card>
    </div>
  );
}
