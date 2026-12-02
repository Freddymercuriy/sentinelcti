"use client";

import { useCallback, useState } from "react";
import { useToast } from "@/components/ui/Overlay";
import { ApiError } from "./api";

/** Runs a mutation, toasting success or a readable error (incl. 403 and 429 Retry-After). */
export function useAction() {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const run = useCallback(
    async <T>(key: string, fn: () => Promise<T>, success?: string): Promise<T | undefined> => {
      setBusy(key);
      try {
        const r = await fn();
        if (success) toast("success", success);
        return r;
      } catch (e) {
        if (e instanceof ApiError) {
          if (e.isForbidden) toast("error", "Not permitted: your role does not allow this action.");
          else if (e.isRateLimited) toast("error", e.message);
          else if (e.status !== 401) toast("error", `${e.message}${e.requestId ? ` (request ${e.requestId})` : ""}`);
        } else toast("error", e instanceof Error ? e.message : String(e));
        throw e;
      } finally {
        setBusy(null);
      }
    },
    [toast],
  );
  /** Like run() but swallows the error after toasting. */
  const attempt = useCallback(
    async <T>(key: string, fn: () => Promise<T>, success?: string) => {
      try {
        return await run(key, fn, success);
      } catch {
        return undefined;
      }
    },
    [run],
  );
  return { run, attempt, busy };
}
