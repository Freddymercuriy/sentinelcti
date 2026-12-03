"use client";

import { Ban, CircleAlert, Hourglass, Inbox, type LucideIcon } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { ApiError } from "@/lib/api";
import { cx } from "@/lib/format";
import { Button } from "./Button";

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("skeleton rounded", className ?? "h-4 w-full")} aria-hidden />;
}

export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div role="status" aria-label="Loading" className="space-y-3 p-4">
      {Array.from({ length: rows }, (_, r) => (
        <div key={r} className="flex gap-4">
          {Array.from({ length: cols }, (_, c) => (
            <Skeleton key={c} className={cx("h-4", c === 0 ? "w-1/3" : "flex-1")} />
          ))}
        </div>
      ))}
    </div>
  );
}

/** Nothing to show: says so, and suggests the next step (text in `children`, a button or link in `action`). */
export function EmptyState({ title, children, action, icon: Icon = Inbox }: { title: string; children?: ReactNode; action?: ReactNode; icon?: LucideIcon }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1.5 px-4 py-12 text-center">
      <span className="mb-1 grid h-10 w-10 place-items-center rounded-full bg-panel-2 text-muted" aria-hidden>
        <Icon size={18} />
      </span>
      <div className="text-sm font-semibold text-fg">{title}</div>
      {children ? <div className="max-w-md text-sm text-muted">{children}</div> : null}
      {action ? <div className="mt-2 flex flex-wrap justify-center gap-2">{action}</div> : null}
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
    <div className="mt-1 flex items-center gap-3">
      <span>{left > 0 ? `Retry available in ${left}s` : "You can retry now."}</span>
      {onRetry ? (
        <Button size="sm" disabled={left > 0} onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

function Notice({ tone, icon: Icon, title, compact, children }: { tone: "neutral" | "warn" | "danger"; icon: LucideIcon; title: string; compact?: boolean; children: ReactNode }) {
  const cls = {
    neutral: "border-line-strong bg-panel-2 text-muted",
    warn: "border-warn-line bg-warn-soft text-fg-2",
    danger: "border-danger-line bg-danger-soft text-fg-2",
  }[tone];
  const iconCls = { neutral: "text-muted", warn: "text-warn", danger: "text-danger" }[tone];
  return (
    <div role="alert" className={cx("flex items-start gap-3 rounded-lg border text-sm", cls, compact ? "p-2.5" : "p-4")}>
      <Icon size={18} aria-hidden className={cx("mt-0.5 shrink-0", iconCls)} />
      <div className="min-w-0 flex-1">
        <div className="font-semibold text-fg">{title}</div>
        {children}
      </div>
    </div>
  );
}

/** Error panel: 403 → inline "not permitted", 429 → Retry-After countdown, else message + request id. */
export function ErrorState({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  const e = error instanceof ApiError ? error : null;
  if (e?.isForbidden) {
    return (
      <Notice tone="neutral" icon={Ban} title="Not permitted" compact={compact}>
        <div>Your role does not include access to this. Ask an administrator if you need it.</div>
      </Notice>
    );
  }
  if (e?.isRateLimited) {
    return (
      <Notice tone="warn" icon={Hourglass} title="Rate limited" compact={compact}>
        {e.retryAfter != null ? <RetryCountdown seconds={e.retryAfter} onRetry={onRetry} /> : <div>Please retry shortly.</div>}
      </Notice>
    );
  }
  const message = e ? e.message : error instanceof Error ? error.message : "Something went wrong.";
  return (
    <Notice tone="danger" icon={CircleAlert} title={e?.isNotFound ? "Not found" : "Request failed"} compact={compact}>
      <div className="break-words">{message}</div>
      {e?.requestId ? <div className="mt-1 font-mono text-xs text-muted">request id {e.requestId}</div> : null}
      {onRetry ? (
        <Button size="sm" className="mt-2" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </Notice>
  );
}

/** Inline "not permitted" state for pages/sections the current role cannot read. */
export function NotPermitted() {
  return <ErrorState error={new ApiError({ status: 403, code: "forbidden", message: "Not permitted" })} />;
}
