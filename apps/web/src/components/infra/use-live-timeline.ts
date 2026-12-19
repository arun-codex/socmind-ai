"use client";

import { useEffect, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { observationRow } from "@/lib/classic-infra";
import { useInfraStream } from "./use-infra-stream";

export function useLiveTimeline(userId: string | undefined, paused: boolean) {
  const enabled = Boolean(userId) && !paused;
  const { data, isError, refetch } = useQuery({
    queryKey: ["classic-monitor", userId, "live"],
    enabled,
    queryFn: async () => {
      const result = await api.getInfraTimeline("live", 200);
      if (result.data_mode !== "live") throw new Error("Unexpected timeline mode");
      return result.items.slice(0, 200).map(observationRow);
    },
    gcTime: 0,
    retry: false,
    staleTime: 0,
    refetchInterval: enabled ? 30_000 : false,
  });

  // Batch events without postponing refresh indefinitely during a busy stream.
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null);
  const { status } = useInfraStream(() => {
    if (pending.current !== null) return;
    pending.current = setTimeout(() => {
      pending.current = null;
      void refetch({ cancelRefetch: false });
    }, 250);
  }, enabled);

  useEffect(() => {
    if (enabled && status === "connected") void refetch({ cancelRefetch: false });
    return () => {
      if (pending.current !== null) clearTimeout(pending.current);
      pending.current = null;
    };
  }, [enabled, userId, status, refetch]);

  return {
    status,
    rows: userId && !isError ? data ?? [] : [],
    empty: isError ? "Infrastructure timeline unavailable."
      : !data && paused ? "Resume display to load infrastructure."
      : !data ? "Loading infrastructure…"
      : "No matching infrastructure activity in the latest samples.",
  };
}
