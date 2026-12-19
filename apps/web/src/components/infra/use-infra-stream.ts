"use client";

import { useEffect, useRef, useState } from "react";

export type InfraStreamStatus = "connected" | "reconnecting" | "disconnected";

export function useInfraStream(onEvent?: (payload: Record<string, unknown>) => void, enabled = true) {
  const [status, setStatus] = useState<InfraStreamStatus>(enabled ? "reconnecting" : "disconnected");
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled) {
      setStatus("disconnected");
      return;
    }
    let es: EventSource | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let closed = false;
    let attempt = 0;

    const connect = () => {
      if (closed) return;
      setStatus(attempt === 0 ? "reconnecting" : "reconnecting");
      es = new EventSource("/api/v1/infra/stream", { withCredentials: true });
      es.onopen = () => {
        attempt = 0;
        setStatus("connected");
      };
      es.addEventListener("ready", () => {
        attempt = 0;
        setStatus("connected");
      });
      es.onmessage = (ev) => {
        attempt = 0;
        setStatus("connected");
        const now = new Date().toISOString();
        setLastEventAt(now);
        try {
          const parsed = JSON.parse(ev.data) as Record<string, unknown>;
          onEventRef.current?.(parsed);
        } catch {
          // ignore keepalive / non-json
        }
      };
      es.onerror = () => {
        es?.close();
        if (closed) return;
        setStatus("reconnecting");
        attempt += 1;
        const delay = Math.min(30000, 1000 * Math.pow(2, Math.min(attempt, 5)));
        timer = setTimeout(connect, delay);
      };
    };

    connect();
    return () => {
      closed = true;
      es?.close();
      if (timer) clearTimeout(timer);
    };
  }, [enabled]);

  return { status, lastEventAt };
}
