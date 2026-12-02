"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/Button";
import { ErrorState, Skeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx } from "@/lib/format";
import { useLiveStatus } from "@/lib/live";
import { NAV, activeHref } from "./nav";

function Sidebar() {
  const pathname = usePathname() ?? "/";
  const { can } = useAuth();
  const current = activeHref(pathname);
  return (
    <nav aria-label="Main" className="flex h-full w-56 shrink-0 flex-col border-r border-line bg-panel">
      <div className="flex h-12 items-center gap-2 border-b border-line px-4">
        <span aria-hidden className="grid h-6 w-6 place-items-center rounded bg-sky-500 text-xs font-black text-slate-950">S</span>
        <span className="text-sm font-semibold tracking-wide">SentinelCTI</span>
      </div>
      <div className="flex-1 overflow-y-auto py-2">
        {NAV.map((group) => {
          const items = group.items.filter((i) => can(i.perm));
          if (items.length === 0) return null;
          return (
            <div key={group.label} className="mb-2">
              <div className="px-4 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{group.label}</div>
              <ul>
                {items.map((item) => {
                  const active = item.href === current;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        aria-current={active ? "page" : undefined}
                        className={cx(
                          "mx-2 flex items-center gap-2 rounded-md px-2 py-1.5 text-sm",
                          active ? "bg-sky-500/15 text-sky-100" : "text-slate-300 hover:bg-panel-2 hover:text-fg",
                        )}
                      >
                        <span aria-hidden className={cx("w-4 text-center text-xs", active ? "text-sky-300" : "text-slate-500")}>
                          {item.icon}
                        </span>
                        {item.label}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </div>
    </nav>
  );
}

const LIVE_LABEL = {
  live: ["bg-emerald-400", "Live"],
  connecting: ["bg-amber-400 animate-pulse", "Connecting"],
  reconnecting: ["bg-amber-400 animate-pulse", "Reconnecting"],
  off: ["bg-slate-500", "Offline"],
} as const;

function SessionExpiry({ iso }: { iso: string | null }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 30000);
    return () => clearInterval(t);
  }, []);
  if (!iso) return null;
  const ms = Date.parse(iso) - now;
  if (Number.isNaN(ms)) return null;
  const mins = Math.max(0, Math.floor(ms / 60000));
  const text = mins >= 60 ? `${Math.floor(mins / 60)}h ${mins % 60}m` : `${mins}m`;
  return (
    <span className={cx("text-xs", mins < 15 ? "text-amber-300" : "text-muted")} title={`Session expires at ${new Date(iso).toISOString()}`}>
      session {text}
    </span>
  );
}

function TopBar() {
  const { me, logout } = useAuth();
  const live = useLiveStatus();
  const [dot, label] = LIVE_LABEL[live];
  const [busy, setBusy] = useState(false);
  return (
    <header className="flex h-12 shrink-0 items-center justify-between gap-4 border-b border-line bg-panel/80 px-4">
      <div className="flex items-center gap-2 text-xs text-muted" role="status" aria-live="polite">
        <span className={cx("h-2 w-2 rounded-full", dot)} aria-hidden />
        <span>{label}</span>
        <span className="hidden text-slate-600 md:inline">· event stream</span>
      </div>
      {me ? (
        <div className="flex items-center gap-3">
          <SessionExpiry iso={me.session_expires_at} />
          <div className="text-right leading-tight">
            <div className="text-sm text-fg">{me.user.display_name}</div>
            <div className="flex justify-end gap-1">
              {me.roles.map((r) => (
                <span key={r} className="rounded bg-slate-800 px-1 text-[10px] uppercase tracking-wide text-slate-300">
                  {r}
                </span>
              ))}
            </div>
          </div>
          <Button
            size="sm"
            busy={busy}
            onClick={async () => {
              setBusy(true);
              await logout();
            }}
          >
            Log out
          </Button>
        </div>
      ) : null}
    </header>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const { me, loading, error, refresh } = useAuth();
  return (
    <div className="flex h-screen overflow-hidden">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-sky-500 focus:px-3 focus:py-1 focus:text-slate-950">
        Skip to content
      </a>
      {me ? <Sidebar /> : <div className="w-56 shrink-0 border-r border-line bg-panel" />}
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main id="main" className="min-h-0 flex-1 overflow-y-auto p-5">
          {loading ? (
            <div className="space-y-3" role="status" aria-label="Loading session">
              <Skeleton className="h-7 w-64" />
              <Skeleton className="h-28 w-full" />
              <Skeleton className="h-64 w-full" />
            </div>
          ) : error && !me ? (
            <ErrorState error={error} onRetry={() => void refresh()} />
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}
