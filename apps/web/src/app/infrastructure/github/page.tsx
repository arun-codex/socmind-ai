"use client";

import React from "react";
import { GitBranch } from "lucide-react";
import { EmptyState } from "@/components/ui/empty-state";

export default function GitHubReposPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <GitBranch className="h-5 w-5 text-primary" /> GitHub Repositories
        </h1>
        <p className="text-sm text-muted">
          Optional read-only GitHub integration for workflow results, deployments, and authorized security alerts (Phase 4.7).
        </p>
      </div>
      <EmptyState
        icon={<GitBranch className="h-6 w-6" />}
        title="GitHub integration not configured"
        description="Configure a minimal read-only GitHub token in server-side environment variables to monitor repository activity, workflow runs, and dependency alerts."
      />
    </div>
  );
}
