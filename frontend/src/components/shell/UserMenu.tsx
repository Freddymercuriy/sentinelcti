"use client";

import { ChevronDown, LogOut, Monitor, Moon, Sun, type LucideIcon } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { useAuth } from "@/lib/auth";
import { cx } from "@/lib/format";
import { DENSITIES, THEMES, type Theme } from "@/lib/prefs";
import { usePrefs } from "@/lib/usePrefs";

const THEME_ICON: Record<Theme, LucideIcon> = { system: Monitor, dark: Moon, light: Sun };
const THEME_LABEL: Record<Theme, string> = { system: "System", dark: "Dark", light: "Light" };

export function initials(name: string | null | undefined): string {
  const parts = (name ?? "").trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  return (parts[0]![0]! + (parts.length > 1 ? parts[parts.length - 1]![0]! : "")).toUpperCase();
}

/** How long the session still lasts; refreshed every 30 s. */
export function sessionLeft(iso: string | null, now: number): { text: string; soon: boolean } | null {
  if (!iso) return null;
  const ms = Date.parse(iso) - now;
  if (Number.isNaN(ms)) return null;
  const mins = Math.max(0, Math.floor(ms / 60000));
  return { text: mins >= 60 ? `${Math.floor(mins / 60)}h ${mins % 60}m` : `${mins}m`, soon: mins < 15 };
}

function Segmented<T extends string>({ label, options, value, onChange, render }: { label: string; options: readonly T[]; value: T; onChange: (v: T) => void; render: (v: T) => React.ReactNode }) {
  return (
    <div role="radiogroup" aria-label={label} className="grid auto-cols-fr grid-flow-col gap-0.5 rounded-md bg-panel-3 p-0.5">
      {options.map((o) => (
        <button
          key={o}
          type="button"
          role="radio"
          aria-checked={value === o}
          onClick={() => onChange(o)}
          className={cx("inline-flex h-7 items-center justify-center gap-1.5 rounded px-2 text-xs font-medium transition-colors", value === o ? "bg-panel text-fg shadow-card" : "text-muted hover:text-fg")}
        >
          {render(o)}
        </button>
      ))}
    </div>
  );
}

export function UserMenu() {
  const { me, logout } = useAuth();
  const prefs = usePrefs();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panelId = useId();

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 30000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      button.current?.focus();
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  if (!me) return null;
  const session = sessionLeft(me.session_expires_at, now);
  return (
    <div ref={root} className="relative">
      <button
        ref={button}
        type="button"
        aria-haspopup="true"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => setOpen((o) => !o)}
        className="flex h-9 items-center gap-2 rounded-md pl-1 pr-1.5 text-sm hover:bg-panel-3"
      >
        <span aria-hidden className="grid h-7 w-7 place-items-center rounded-full bg-accent-soft text-xs font-semibold text-accent">
          {initials(me.user.display_name)}
        </span>
        <span className="sr-only">Account: {me.user.display_name ?? "user"}</span>
        <span aria-hidden className="hidden max-w-40 truncate text-fg lg:inline">{me.user.display_name}</span>
        {session?.soon ? <span className="rounded bg-warn-soft px-1.5 py-0.5 text-[11px] font-medium text-warn">{session.text} left</span> : null}
        <ChevronDown size={14} aria-hidden className="text-muted" />
      </button>
      {open ? (
        <div id={panelId} role="group" aria-label="Account menu" className="anim-rise absolute right-0 top-full z-30 mt-1.5 w-72 rounded-lg border border-line-strong bg-panel p-1.5 shadow-pop">
          <div className="px-2.5 py-2">
            <div className="truncate text-sm font-semibold text-fg">{me.user.display_name}</div>
            {me.user.email ? <div className="truncate text-xs text-muted">{me.user.email}</div> : null}
            <div className="mt-2 flex flex-wrap items-center gap-1">
              {me.roles.map((r) => (
                <span key={r} className="rounded bg-panel-3 px-1.5 py-0.5 text-[11px] font-medium text-fg-2">
                  {r}
                </span>
              ))}
              {session ? (
                <span className={cx("ml-auto text-xs", session.soon ? "text-warn" : "text-muted")} title={`Session expires at ${new Date(me.session_expires_at ?? "").toISOString()}`}>
                  session {session.text}
                </span>
              ) : null}
            </div>
          </div>
          <div className="my-1 border-t border-line" />
          <div className="space-y-2.5 px-2.5 py-2">
            <div>
              <div className="mb-1 text-xs text-muted">Theme</div>
              <Segmented
                label="Theme"
                options={THEMES}
                value={prefs.theme}
                onChange={(t) => prefs.set("theme", t)}
                render={(t) => {
                  const Icon = THEME_ICON[t];
                  return (
                    <>
                      <Icon size={13} aria-hidden />
                      {THEME_LABEL[t]}
                    </>
                  );
                }}
              />
            </div>
            <div>
              <div className="mb-1 text-xs text-muted">Table rows</div>
              <Segmented label="Table rows" options={DENSITIES} value={prefs.density} onChange={(d) => prefs.set("density", d)} render={(d) => <span className="inline-block first-letter:uppercase">{d}</span>} />
            </div>
          </div>
          <div className="my-1 border-t border-line" />
          <button
            type="button"
            disabled={busy}
            aria-busy={busy || undefined}
            onClick={async () => {
              setBusy(true);
              await logout();
            }}
            className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-sm text-fg-2 hover:bg-panel-3 hover:text-fg disabled:opacity-50"
          >
            <LogOut size={15} aria-hidden className="text-muted" />
            Log out
          </button>
        </div>
      ) : null}
    </div>
  );
}
