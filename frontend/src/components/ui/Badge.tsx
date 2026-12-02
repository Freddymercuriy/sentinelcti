import type { ReactNode } from "react";
import { cx, humanize } from "@/lib/format";
import { severityStyle } from "@/lib/severity";

export function Badge({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span
      title={title}
      className={cx(
        "inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase leading-none tracking-wide",
        className ?? "border-line-strong bg-panel-2 text-muted",
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  const s = severityStyle(severity);
  return (
    <Badge className={s.badge}>
      <span className={cx("h-1.5 w-1.5 rounded-full", s.dot)} aria-hidden />
      {s.label}
    </Badge>
  );
}

const STATUS_TONES: Record<string, string> = {
  new: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  open: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  active: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  ok: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  ready: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  success: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  sent: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  succeeded: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  done: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  partial: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  retrying: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  dead: "border-red-500/40 bg-red-500/10 text-red-300",
  denied: "border-red-500/40 bg-red-500/10 text-red-300",
  resolved: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  closed: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  mitigated: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  reset_completed: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  acknowledged: "border-violet-500/40 bg-violet-500/10 text-violet-300",
  triaged: "border-violet-500/40 bg-violet-500/10 text-violet-300",
  in_progress: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  reset_requested: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  pending: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  queued: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  running: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  never_run: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  missing_key: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  failing: "border-red-500/40 bg-red-500/10 text-red-300",
  failed: "border-red-500/40 bg-red-500/10 text-red-300",
  error: "border-red-500/40 bg-red-500/10 text-red-300",
  false_positive: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  suppressed: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  accepted_risk: "border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-300",
  allowlisted: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  expired: "border-slate-500/40 bg-slate-500/10 text-slate-400",
  disabled: "border-slate-600/40 bg-slate-600/10 text-slate-400",
  // regional items and incident review
  relevant: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  published: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  needs_review: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  unreviewed: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  irrelevant: "border-slate-500/40 bg-slate-500/10 text-slate-400",
  rejected: "border-slate-500/40 bg-slate-500/10 text-slate-400",
};

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const key = status ?? "";
  return <Badge className={STATUS_TONES[key] ?? "border-line-strong bg-panel-2 text-muted"}>{humanize(status)}</Badge>;
}

export function Chip({ children, mono, onRemove, label }: { children: ReactNode; mono?: boolean; onRemove?: () => void; label?: string }) {
  return (
    <span
      className={cx(
        "inline-flex items-center gap-1 rounded border border-line-strong bg-panel-2 px-1.5 py-0.5 text-xs text-fg",
        mono && "font-mono",
      )}
    >
      {children}
      {onRemove ? (
        <button type="button" onClick={onRemove} aria-label={`Remove ${label ?? String(children)}`} className="text-muted hover:text-fg">
          ×
        </button>
      ) : null}
    </span>
  );
}
