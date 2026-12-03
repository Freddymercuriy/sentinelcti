"use client";

import { Check, Copy } from "lucide-react";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { defang } from "@/lib/defang";
import { cx } from "@/lib/format";
import { severityFromScore, severityStyle } from "@/lib/severity";
import { Button } from "./Button";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      size="sm"
      variant="ghost"
      className="px-1.5"
      title={`${label} to clipboard`}
      aria-label={`${label} to clipboard`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          /* clipboard unavailable (insecure context); nothing to do */
        }
      }}
    >
      {done ? <Check size={13} aria-hidden className="text-ok" /> : <Copy size={13} aria-hidden />}
      {done ? <span role="status">Copied</span> : null}
    </Button>
  );
}

/** IOC value: defanged, monospace, never a link; the copy button copies the original value. */
export function IocValue({ value, type, truncate = true }: { value: string; type: string; truncate?: boolean }) {
  return (
    <span className="inline-flex max-w-full items-center gap-1">
      <span className={cx("font-mono text-[13px] text-fg", truncate ? "truncate" : "break-all")} title={defang(value, type)}>
        {defang(value, type)}
      </span>
      <CopyButton text={value} label="Copy" />
    </span>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cx("font-mono text-[13px]", className)}>{children}</span>;
}

export function JsonViewer({ value, label = "JSON", maxHeight = "max-h-96" }: { value: unknown; label?: string; maxHeight?: string }) {
  const text = JSON.stringify(value, null, 2);
  return (
    <div className="overflow-hidden rounded-md border border-line bg-inset">
      <div className="flex items-center justify-between border-b border-line bg-panel-2 px-2 py-1">
        <span className="font-mono text-xs text-muted">{label}</span>
        <CopyButton text={text} label="Copy JSON" />
      </div>
      <pre className={cx("overflow-auto p-3 font-mono text-xs leading-relaxed text-fg-2", maxHeight)} tabIndex={0}>
        {text}
      </pre>
    </div>
  );
}

export function KeyValue({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-5 gap-y-1.5 text-sm">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words text-fg">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Section({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="mb-6">
      <div className="mb-2 flex min-h-7 items-center justify-between gap-2">
        <h3 className="text-[13px] font-semibold text-fg">{title}</h3>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** A titled panel: the one container for dashboard blocks and grouped settings. */
export function Card({ title, actions, children, className, label, flush }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; label?: string; flush?: boolean }) {
  return (
    <section className={cx("card flex min-w-0 flex-col", className)} aria-label={label ?? (typeof title === "string" ? title : undefined)}>
      {title || actions ? (
        <div className="flex min-h-11 items-center justify-between gap-3 border-b border-line px-4 py-2">
          <h2 className="truncate text-sm font-semibold text-fg">{title}</h2>
          {actions ? <div className="flex shrink-0 items-center gap-2 text-xs">{actions}</div> : null}
        </div>
      ) : null}
      <div className={cx("min-h-0 flex-1", flush ? "" : "p-4")}>{children}</div>
    </section>
  );
}

/** A dashboard tile: label, value, optional sub-line and trend; a link when `href` is set. */
export function Kpi({ label, value, sub, href, accent, trend }: { label: string; value: ReactNode; sub?: ReactNode; href?: string; accent?: string; trend?: ReactNode }) {
  const body = (
    <div className={cx("card flex h-full flex-col p-4 transition-colors", href && "hover:border-line-strong hover:bg-panel-2/60")}>
      <div className="text-xs font-medium text-muted">{label}</div>
      <div className="mt-1.5 flex items-end justify-between gap-2">
        <div className={cx("text-2xl font-semibold leading-none", accent ?? "text-fg")}>{value}</div>
        {trend}
      </div>
      {sub ? <div className="mt-2 text-xs text-muted">{sub}</div> : null}
    </div>
  );
  return href ? (
    <Link href={href} className="block rounded-lg">
      {body}
    </Link>
  ) : (
    body
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-fg">{title}</h1>
        {description ? <p className="mt-1 max-w-3xl text-sm text-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: Array<{ id: T; label: string }>; value: T; onChange: (t: T) => void }) {
  return (
    <div
      role="tablist"
      className="mb-4 flex gap-1 border-b border-line"
      onKeyDown={(e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        const i = tabs.findIndex((t) => t.id === value);
        const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
        if (!next) return;
        e.preventDefault();
        onChange(next.id);
        const buttons = e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]');
        buttons[tabs.indexOf(next)]?.focus();
      }}
    >
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          type="button"
          aria-selected={value === t.id}
          tabIndex={value === t.id ? 0 : -1}
          onClick={() => onChange(t.id)}
          className={cx(
            "-mb-px rounded-t-md border-b-2 px-3 py-2 text-sm font-medium transition-colors",
            value === t.id ? "border-accent text-fg" : "border-transparent text-muted hover:border-line-strong hover:text-fg",
          )}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

/**
 * Table classes shared by every list. The wrapper scrolls on both axes, so the header stays in view (sticky) for
 * long lists and wide tables keep their first rows readable at 1366 px; row padding follows the density setting.
 */
export const tableCls = {
  wrap: "card max-h-[calc(100dvh-9.5rem)] overflow-auto",
  table: "w-full border-separate border-spacing-0 text-sm",
  th: "sticky top-0 z-10 whitespace-nowrap border-b border-line bg-panel-2 px-(--row-px) py-2 text-left text-xs font-medium text-muted",
  td: "border-b border-line px-(--row-px) py-(--row-py) align-middle",
  tr: "transition-colors hover:bg-panel-2/70 [&:last-child>td]:border-b-0",
  trClickable: "cursor-pointer transition-colors hover:bg-panel-2/70 focus-within:bg-panel-2/70 [&:last-child>td]:border-b-0",
};

export function ScoreBar({ score }: { score: number }) {
  const s = severityStyle(severityFromScore(score));
  return (
    <span className="inline-flex items-center gap-2" title={`risk ${score}/100`}>
      <span className="w-6 text-right font-mono text-xs tabular-nums text-fg">{score}</span>
      <span className="h-1.5 w-14 overflow-hidden rounded-full bg-panel-3" aria-hidden>
        <span className={cx("block h-full rounded-full", s.dot)} style={{ width: `${Math.max(2, Math.min(100, score))}%` }} />
      </span>
    </span>
  );
}
