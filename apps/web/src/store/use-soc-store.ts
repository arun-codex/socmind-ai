"use client";

import { create } from "zustand";
import type { DataMode, LiveEventItem } from "@/lib/types";

export interface CopilotContextTarget {
  type: "alert" | "incident" | "dashboard" | "rule";
  id?: string;
  label?: string;
  initialPrompt?: string;
}

interface SocStoreState {
  dataMode: DataMode;
  setDataMode: (mode: DataMode) => void;

  copilotOpen: boolean;
  copilotContext: CopilotContextTarget | null;
  openCopilot: (ctx?: CopilotContextTarget) => void;
  closeCopilot: () => void;

  streamPaused: boolean;
  setStreamPaused: (paused: boolean) => void;
  autoScroll: boolean;
  setAutoScroll: (enabled: boolean) => void;
  liveEvents: LiveEventItem[];
  pushLiveEvent: (ev: LiveEventItem) => void;
  setLiveEvents: (evs: LiveEventItem[]) => void;
  clearLiveEvents: () => void;
  resetPrivateState: () => void;
}

const MAX_LIVE_BUFFER = 200;

export const useSocStore = create<SocStoreState>((set) => ({
  dataMode: "demo",
  setDataMode: (mode) => set({ dataMode: mode, liveEvents: [] }),

  copilotOpen: false,
  copilotContext: null,
  openCopilot: (ctx) => set({ copilotOpen: true, copilotContext: ctx || null }),
  closeCopilot: () => set({ copilotOpen: false }),

  streamPaused: false,
  setStreamPaused: (paused) => set({ streamPaused: paused }),
  autoScroll: true,
  setAutoScroll: (enabled) => set({ autoScroll: enabled }),

  liveEvents: [],
  pushLiveEvent: (ev) =>
    set((state) => {
      if (state.liveEvents.some((x) => x.id === ev.id)) return state;
      const next = [ev, ...state.liveEvents].slice(0, MAX_LIVE_BUFFER);
      return { liveEvents: next };
    }),
  setLiveEvents: (evs) => set({ liveEvents: evs.slice(0, MAX_LIVE_BUFFER) }),
  clearLiveEvents: () => set({ liveEvents: [] }),
  resetPrivateState: () =>
    set({
      dataMode: "demo",
      copilotOpen: false,
      copilotContext: null,
      streamPaused: false,
      liveEvents: [],
    }),
}));
