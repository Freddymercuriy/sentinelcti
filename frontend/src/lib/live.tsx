"use client";

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useAuth } from "./auth";
import { backoffDelay } from "./backoff";
import type { StreamEventMap, StreamEventType } from "./types";

export type LiveStatus = "off" | "connecting" | "live" | "reconnecting";
type Listener = (type: StreamEventType, data: unknown) => void;

interface LiveState {
  status: LiveStatus;
  subscribe: (fn: Listener) => () => void;
}

const LiveContext = createContext<LiveState>({ status: "off", subscribe: () => () => {} });
const EVENTS: StreamEventType[] = ["alert.created", "alert.updated", "feed.run_finished", "exposure.detected"];

/**
 * One EventSource for the whole app (GET /api/v1/stream, same origin, cookie auth). On error the source is closed
 * and reopened with exponential backoff; the server also closes streams after 300 s, which reconnects the same way.
 */
export function LiveProvider({ children }: { children: ReactNode }) {
  const { can, me, refresh } = useAuth();
  const enabled = !!me && can("dashboard:read") && typeof EventSource !== "undefined";
  const [status, setStatus] = useState<LiveStatus>("off");
  const listeners = useRef(new Set<Listener>());

  useEffect(() => {
    if (!enabled) {
      setStatus("off");
      return;
    }
    let es: EventSource | null = null;
    let attempt = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let stopped = false;

    const connect = () => {
      if (stopped) return;
      setStatus(attempt === 0 ? "connecting" : "reconnecting");
      es = new EventSource("/api/v1/stream", { withCredentials: true });
      es.onopen = () => {
        attempt = 0;
        setStatus("live");
      };
      for (const type of EVENTS) {
        es.addEventListener(type, (ev) => {
          let data: unknown;
          try {
            data = JSON.parse((ev as MessageEvent<string>).data);
          } catch {
            return;
          }
          for (const l of listeners.current) l(type, data);
        });
      }
      es.onerror = () => {
        es?.close();
        es = null;
        if (stopped) return;
        setStatus("reconnecting");
        // After repeated failures, re-check the session: a 401 there redirects to login.
        if (attempt >= 3) void refresh();
        timer = setTimeout(connect, backoffDelay(attempt++));
      };
    };
    connect();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      es?.close();
    };
  }, [enabled, refresh]);

  const value = useRef<LiveState["subscribe"]>((fn) => {
    listeners.current.add(fn);
    return () => listeners.current.delete(fn);
  }).current;

  return <LiveContext.Provider value={{ status, subscribe: value }}>{children}</LiveContext.Provider>;
}

export function useLiveStatus(): LiveStatus {
  return useContext(LiveContext).status;
}

export function useLiveEvent<K extends StreamEventType>(types: K[], handler: (type: K, data: StreamEventMap[K]) => void) {
  const { subscribe } = useContext(LiveContext);
  const ref = useRef(handler);
  ref.current = handler;
  const key = types.join(",");
  useEffect(
    () =>
      subscribe((type, data) => {
        if ((key.split(",") as StreamEventType[]).includes(type)) ref.current(type as K, data as StreamEventMap[K]);
      }),
    [subscribe, key],
  );
}
