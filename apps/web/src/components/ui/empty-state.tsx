import React from "react";
import { cn } from "@/lib/utils";

interface EmptyStateProps {
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
  className?: string;
}

export function EmptyState({ icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center text-center py-10 px-5 gap-3",
        className
      )}
    >
      <div className="h-12 w-12 rounded-[12px] bg-pale text-primary grid place-items-center">
        {icon}
      </div>
      <div className="space-y-1 max-w-[46ch]">
        <h3 className="text-[0.98rem] font-semibold text-ink">{title}</h3>
        <p className="text-[0.875rem] text-muted">{description}</p>
      </div>
      {action && <div className="mt-1 flex flex-wrap gap-2 justify-center">{action}</div>}
    </div>
  );
}
