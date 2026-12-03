import { Check, CircleDot, Clock, Eye, Minus, ShieldCheck, TriangleAlert, X, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cx, humanize } from "@/lib/format";
import { severityStyle, type SeverityShape } from "@/lib/severity";

/** The tones of the status scale. Each one pairs a hue with an icon, so no state is told by colour alone. */
export type Tone = "neutral" | "accent" | "ok" | "warn" | "danger" | "progress" | "violet" | "magenta" | "orange" | "cyan";

export const TONE_CLS: Record<Tone, string> = {
  neutral: "bg-neutral-soft text-neutral",
  accent: "bg-accent-soft text-accent",
  ok: "bg-ok-soft text-ok",
  warn: "bg-warn-soft text-warn",
  danger: "bg-danger-soft text-danger",
  progress: "bg-cyan-soft text-cyan",
  violet: "bg-violet-soft text-violet",
  magenta: "bg-magenta-soft text-magenta",
  orange: "bg-orange-soft text-orange",
  cyan: "bg-cyan-soft text-cyan",
};

const BADGE_BASE = "inline-flex h-5 max-w-full items-center gap-1 whitespace-nowrap rounded px-1.5 text-xs font-medium leading-none";

/**
 * A small label. Pass `tone` for the standard look; `className` replaces the colours (kept for the few badges
 * with a look of their own).
 */
export function Badge({ children, className, title, tone }: { children: ReactNode; className?: string; title?: string; tone?: Tone }) {
  return (
    <span title={title} className={cx(BADGE_BASE, className ?? TONE_CLS[tone ?? "neutral"])}>
      {children}
    </span>
  );
}

function ShapeMark({ shape, className }: { shape: SeverityShape; className?: string }) {
  return (
    <svg viewBox="0 0 10 10" width="10" height="10" aria-hidden className={cx("shrink-0", className)} fill="currentColor">
      {shape === "diamond" ? <path d="M5 0 10 5 5 10 0 5z" /> : null}
      {shape === "triangle" ? <path d="M5 0.6 10 9.4H0z" /> : null}
      {shape === "square" ? <rect x="1" y="1" width="8" height="8" rx="1" /> : null}
      {shape === "circle" ? <circle cx="5" cy="5" r="4.2" /> : null}
      {shape === "ring" ? <circle cx="5" cy="5" r="3.4" fill="none" stroke="currentColor" strokeWidth="1.6" /> : null}
    </svg>
  );
}

/** The severity mark alone (shape + colour); always shown beside the level's name or with a label. */
export function SeverityMark({ severity, className }: { severity: string | null | undefined; className?: string }) {
  const s = severityStyle(severity);
  return <ShapeMark shape={s.shape} className={cx(s.text, className)} />;
}

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  const s = severityStyle(severity);
  return (
    <span className={cx(BADGE_BASE, "font-semibold", s.badge)}>
      <ShapeMark shape={s.shape} />
      <span className="inline-block first-letter:uppercase">{s.label}</span>
    </span>
  );
}

type StatusKind = "ok" | "warn" | "danger" | "progress" | "new" | "seen" | "idle" | "risk";

const KIND: Record<StatusKind, { tone: Tone; icon: LucideIcon }> = {
  ok: { tone: "ok", icon: Check },
  warn: { tone: "warn", icon: TriangleAlert },
  danger: { tone: "danger", icon: X },
  progress: { tone: "progress", icon: Clock },
  new: { tone: "accent", icon: CircleDot },
  seen: { tone: "violet", icon: Eye },
  idle: { tone: "neutral", icon: Minus },
  risk: { tone: "magenta", icon: ShieldCheck },
};

/** Every status word of the API mapped to one kind: healthy (ok), degraded (warn), offline (danger) and the rest. */
const STATUS_KIND: Record<string, StatusKind> = {
  new: "new",
  open: "new",
  active: "ok",
  ok: "ok",
  ready: "ok",
  success: "ok",
  sent: "ok",
  succeeded: "ok",
  done: "ok",
  resolved: "ok",
  mitigated: "ok",
  reset_completed: "ok",
  relevant: "ok",
  published: "ok",
  online: "ok",
  partial: "warn",
  retrying: "warn",
  missing_key: "warn",
  needs_review: "warn",
  unreviewed: "warn",
  degraded: "warn",
  dead: "danger",
  denied: "danger",
  failing: "danger",
  failed: "danger",
  error: "danger",
  offline: "danger",
  acknowledged: "seen",
  triaged: "seen",
  in_progress: "progress",
  reset_requested: "progress",
  pending: "progress",
  queued: "progress",
  running: "progress",
  checking: "progress",
  accepted_risk: "risk",
  closed: "idle",
  never_run: "idle",
  false_positive: "idle",
  suppressed: "idle",
  allowlisted: "idle",
  expired: "idle",
  disabled: "idle",
  paused: "idle",
  irrelevant: "idle",
  rejected: "idle",
};

export function statusTone(status: string | null | undefined): Tone {
  return KIND[STATUS_KIND[status ?? ""] ?? "idle"].tone;
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const kind = STATUS_KIND[status ?? ""];
  if (!kind) return <Badge><span className="inline-block first-letter:uppercase">{humanize(status)}</span></Badge>;
  const { tone, icon: Icon } = KIND[kind];
  return (
    <Badge tone={tone}>
      <Icon size={12} strokeWidth={2.5} aria-hidden className="shrink-0" />
      <span className={status === "ok" ? "uppercase" : "inline-block first-letter:uppercase"}>{humanize(status)}</span>
    </Badge>
  );
}

/** A health dot with its label: healthy, degraded or offline (plus idle and in progress). */
export function StatusDot({ status, label }: { status: string; label?: string }) {
  const kind = STATUS_KIND[status] ?? "idle";
  const { tone, icon: Icon } = KIND[kind];
  const text = TONE_CLS[tone].split(" ")[1];
  return (
    <span className={cx("inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium", text)}>
      <Icon size={13} strokeWidth={2.5} aria-hidden className="shrink-0" />
      <span className="inline-block first-letter:uppercase">{label ?? humanize(status)}</span>
    </span>
  );
}

export function Chip({ children, mono, onRemove, label }: { children: ReactNode; mono?: boolean; onRemove?: () => void; label?: string }) {
  return (
    <span className={cx("inline-flex h-6 items-center gap-1 rounded border border-line-strong bg-panel-2 px-1.5 text-xs text-fg", mono && "font-mono")}>
      {children}
      {onRemove ? (
        <button type="button" onClick={onRemove} aria-label={`Remove ${label ?? String(children)}`} className="-mr-0.5 grid h-4 w-4 place-items-center rounded text-muted hover:bg-panel-3 hover:text-fg">
          <X size={12} aria-hidden />
        </button>
      ) : null}
    </span>
  );
}
