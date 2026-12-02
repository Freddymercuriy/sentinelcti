"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type Query } from "./api";
import { useAuth } from "./auth";
import type { Page } from "./types";

function toError(e: unknown): ApiError {
  return e instanceof ApiError ? e : new ApiError({ status: 0, code: "network", message: e instanceof Error ? e.message : String(e) });
}

/** GET a resource; `path=null` skips the request (e.g. missing permission or nothing selected). */
export function useApiQuery<T>(path: string | null, query?: Query) {
  const { client } = useAuth();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const [tick, setTick] = useState(0);
  const key = path === null ? null : path + JSON.stringify(query ?? {});

  useEffect(() => {
    if (key === null || path === null) {
      setLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    client
      .get<T>(path, query, ctrl.signal)
      .then((d) => {
        if (!ctrl.signal.aborted) setData(d);
      })
      .catch((e: unknown) => {
        if (!ctrl.signal.aborted && !(e instanceof DOMException && e.name === "AbortError")) setError(toError(e));
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
    // `key` captures path + query by value.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick, client]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload, setData };
}

/** Keyset-paginated list with "load more". Resets when the query changes. */
export function useCursorList<T>(path: string | null, query?: Query, limit = 50) {
  const { client } = useAuth();
  const [items, setItems] = useState<T[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [tick, setTick] = useState(0);
  const key = path === null ? null : path + JSON.stringify(query ?? {});
  const gen = useRef(0);

  useEffect(() => {
    if (key === null || path === null) {
      setLoading(false);
      return;
    }
    const my = ++gen.current;
    setLoading(true);
    setError(null);
    client
      .get<Page<T>>(path, { ...query, limit })
      .then((p) => {
        if (gen.current !== my) return;
        setItems(p.items);
        setCursor(p.next_cursor);
      })
      .catch((e: unknown) => gen.current === my && setError(toError(e)))
      .finally(() => gen.current === my && setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick, client, limit]);

  const loadMore = useCallback(async () => {
    if (!cursor || path === null) return;
    const my = gen.current;
    setLoadingMore(true);
    try {
      const p = await client.get<Page<T>>(path, { ...query, limit, cursor });
      if (gen.current !== my) return;
      setItems((prev) => [...prev, ...p.items]);
      setCursor(p.next_cursor);
    } catch (e) {
      setError(toError(e));
    } finally {
      setLoadingMore(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cursor, key, client, limit]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { items, setItems, error, loading, loadingMore, hasMore: cursor !== null, loadMore, reload };
}

/** Debounced value for search inputs. */
export function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}
