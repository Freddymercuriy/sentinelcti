"use client";

import { useEffect, useState, type ReactNode } from "react";
import { ApiError } from "@/lib/api";
import { cx } from "@/lib/format";
import { Button } from "./Button";

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("animate-pulse rounded bg-slate-800/70", className ?? "h-4 w-full")} aria-hidden />;
}

export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div role="status" aria-label="Loading" className="space-y-2 p-3">
      {Array.from({ length: rows }, (_, r) => (
        <div key={r} className="flex gap-3">
          {Array.from({ length: cols }, (_, c) => (
            <Skeleton key={c} className={cx("h-5", c === 0 ? "w-1/3" : "flex-1")} />
          ))}
        </div>
      ))}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-4 py-10 text-center">
      <div className="text-sm font-semibold text-fg">{title}</div>
      {children ? <div className="text-sm text-muted">{children}</div> : null}
    </div>
  );
}

function RetryCountdown({ seconds, onRetry }: { seconds: number; onRetry?: () => void }) {
  const [left, setLeft] = useState(seconds);
  useEffect(() => {
    if (left <= 0) return;
    const t = setTimeout(() => setLeft((n) => n - 1), 1000);
    return () => clearTimeout(t);
  }, [left]);
  return (
    <div className="flex items-center gap-3">
      <span>{left > 0 ? `Retry available in ${left}s` : "You can retry now."}</span>
      {onRetry ? (
        <Button size="sm" disabled={left > 0} onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

/** Error panel: 403 → inline "not permitted", 429 → Retry-After countdown, else message + request id. */
export function ErrorState({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  const e = error instanceof ApiError ? error : null;
  if (e?.isForbidden) {
    return (
      <div role="alert" className={cx("flex items-start gap-3 rounded-md border border-line-strong bg-panel-2 text-sm", compact ? "p-2" : "p-4")}>
        <span aria-hidden className="text-lg leading-none">⛔</span>
        <div>
          <div className="font-semibold text-fg">Not permitted</div>
          <div className="text-muted">Your role does not include access to this. Ask an administrator if you need it.</div>
        </div>
      </div>
    );
  }
  if (e?.isRateLimited) {
    return (
      <div role="alert" className={cx("rounded-md border border-amber-500/40 bg-amber-500/10 text-sm text-amber-200", compact ? "p-2" : "p-4")}>
        <div className="font-semibold">Rate limited</div>
        {e.retryAfter != null ? <RetryCountdown seconds={e.retryAfter} onRetry={onRetry} /> : <div>Please retry shortly.</div>}
      </div>
    );
  }
  const message = e ? e.message : error instanceof Error ? error.message : "Something went wrong.";
  return (
    <div role="alert" className={cx("rounded-md border border-red-500/40 bg-red-500/10 text-sm text-red-200", compact ? "p-2" : "p-4")}>
      <div className="font-semibold">{e?.isNotFound ? "Not found" : "Request failed"}</div>
      <div className="break-words">{message}</div>
      {e?.requestId ? <div className="mt-1 font-mono text-xs text-red-300/80">request id {e.requestId}</div> : null}
      {onRetry ? (
        <Button size="sm" className="mt-2" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

/** Inline "not permitted" state for pages/sections the current role cannot read. */
export function NotPermitted() {
  return <ErrorState error={new ApiError({ status: 403, code: "forbidden", message: "Not permitted" })} />;
}
