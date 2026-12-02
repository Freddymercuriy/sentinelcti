"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";
import { defang } from "@/lib/defang";
import { cx } from "@/lib/format";
import { Button } from "./Button";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      size="sm"
      variant="ghost"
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
      {done ? "Copied" : label}
    </Button>
  );
}

/** IOC value: defanged, monospace, never a link; the copy button copies the original value. */
export function IocValue({ value, type, truncate = true }: { value: string; type: string; truncate?: boolean }) {
  return (
    <span className="inline-flex max-w-full items-center gap-1">
      <span className={cx("font-mono text-[13px] text-amber-100", truncate ? "truncate" : "break-all")} title={defang(value, type)}>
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
    <div className="rounded-md border border-line bg-black/40">
      <div className="flex items-center justify-between border-b border-line px-2 py-1">
        <span className="text-xs font-medium text-muted">{label}</span>
        <CopyButton text={text} label="Copy JSON" />
      </div>
      <pre className={cx("overflow-auto p-3 font-mono text-xs leading-relaxed text-slate-200", maxHeight)}>{text}</pre>
    </div>
  );
}

export function KeyValue({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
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
    <section className="mb-5">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-muted">{title}</h3>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** A dashboard tile: label, big value, optional sub-line; a link when `href` is set. */
export function Kpi({ label, value, sub, href, accent }: { label: string; value: ReactNode; sub?: ReactNode; href?: string; accent?: string }) {
  const body = (
    <div className={cx("card h-full p-3 transition-colors", href && "hover:border-line-strong")}>
      <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">{label}</div>
      <div className={cx("mt-1 text-2xl font-semibold tabular-nums", accent ?? "text-fg")}>{value}</div>
      {sub ? <div className="mt-0.5 text-xs text-muted">{sub}</div> : null}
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
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-fg">{title}</h1>
        {description ? <p className="mt-0.5 text-sm text-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: Array<{ id: T; label: string }>; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="mb-3 flex gap-1 border-b border-line">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          type="button"
          aria-selected={value === t.id}
          onClick={() => onChange(t.id)}
          className={cx(
            "-mb-px border-b-2 px-3 py-1.5 text-sm",
            value === t.id ? "border-sky-400 text-fg" : "border-transparent text-muted hover:text-fg",
          )}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

export const tableCls = {
  wrap: "card overflow-x-auto",
  table: "w-full border-collapse text-sm",
  th: "sticky top-0 border-b border-line bg-panel px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wider text-muted",
  td: "border-b border-line/60 px-3 py-2 align-middle",
  tr: "hover:bg-panel-2/70",
  trClickable: "cursor-pointer hover:bg-panel-2/70 focus-within:bg-panel-2/70",
};

export function ScoreBar({ score }: { score: number }) {
  const color = score >= 90 ? "bg-sev-critical" : score >= 70 ? "bg-sev-high" : score >= 40 ? "bg-sev-medium" : score >= 15 ? "bg-sev-low" : "bg-sev-info";
  return (
    <span className="inline-flex items-center gap-2" title={`risk ${score}/100`}>
      <span className="font-mono text-xs tabular-nums text-fg">{score}</span>
      <span className="h-1.5 w-14 overflow-hidden rounded bg-slate-800" aria-hidden>
        <span className={cx("block h-full", color)} style={{ width: `${Math.max(2, Math.min(100, score))}%` }} />
      </span>
    </span>
  );
}
