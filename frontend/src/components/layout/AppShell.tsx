"use client";

import { ChevronDown, ChevronRight, Moon, PanelLeftClose, PanelLeftOpen, Search, ShieldCheck, Sun } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { CommandPalette } from "@/components/shell/CommandPalette";
import { UserMenu } from "@/components/shell/UserMenu";
import { IconButton } from "@/components/ui/Button";
import { ErrorState, Skeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx } from "@/lib/format";
import { useLiveStatus } from "@/lib/live";
import { usePrefs } from "@/lib/usePrefs";
import { NAV, activeHref, breadcrumbs } from "./nav";

const GROUPS_KEY = "sentinel_nav_closed";

/** Sidebar groups the user has folded (remembered per browser; the group of the current page always shows). */
function useClosedGroups() {
  const [closed, setClosed] = useState<string[]>([]);
  useEffect(() => {
    try {
      const raw = JSON.parse(window.localStorage.getItem(GROUPS_KEY) ?? "[]");
      if (Array.isArray(raw)) setClosed(raw.filter((x): x is string => typeof x === "string"));
    } catch {
      /* storage unavailable or malformed: every group stays open */
    }
  }, []);
  const toggle = (label: string) =>
    setClosed((prev) => {
      const next = prev.includes(label) ? prev.filter((l) => l !== label) : [...prev, label];
      try {
        window.localStorage.setItem(GROUPS_KEY, JSON.stringify(next));
      } catch {
        /* not remembered, still works for this visit */
      }
      return next;
    });
  return { closed, toggle };
}

function Sidebar() {
  const pathname = usePathname() ?? "/";
  const { can } = useAuth();
  const { nav, set } = usePrefs();
  const { closed, toggle } = useClosedGroups();
  const current = activeHref(pathname);
  const rail = nav === "rail";
  return (
    <nav aria-label="Main" className="flex h-full w-(--shell-nav) shrink-0 flex-col border-r border-line bg-panel transition-[width] duration-150">
      <Link href="/" className={cx("flex h-12 shrink-0 items-center gap-2.5 border-b border-line", rail ? "justify-center" : "px-4")} aria-label="SentinelCTI home">
        <span aria-hidden className="grid h-7 w-7 shrink-0 place-items-center rounded-md bg-accent-solid text-on-accent">
          <ShieldCheck size={16} strokeWidth={2.25} />
        </span>
        {rail ? null : <span className="text-[15px] font-semibold tracking-tight text-fg">SentinelCTI</span>}
      </Link>
      <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden py-2">
        {NAV.map((group, gi) => {
          const items = group.items.filter((i) => can(i.perm));
          if (items.length === 0) return null;
          const holdsCurrent = items.some((i) => i.href === current);
          const open = rail || holdsCurrent || !closed.includes(group.label);
          const listId = `nav-group-${gi}`;
          return (
            <div key={group.label} className={cx(rail ? "mx-2 border-t border-line py-1.5 first:border-t-0" : "mb-1")}>
              {rail ? null : (
                <button
                  type="button"
                  aria-expanded={open}
                  aria-controls={listId}
                  onClick={() => toggle(group.label)}
                  className="group flex w-full items-center justify-between px-4 pb-1 pt-2.5 text-left text-xs font-medium text-subtle hover:text-fg"
                >
                  {group.label}
                  {open ? <ChevronDown size={12} aria-hidden className="opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100" /> : <ChevronRight size={12} aria-hidden />}
                </button>
              )}
              {open ? (
                <ul id={listId} className={cx(rail ? "space-y-0.5" : "space-y-px px-2")}>
                  {items.map((item) => {
                    const active = item.href === current;
                    const Icon = item.icon;
                    return (
                      <li key={item.href}>
                        <Link
                          href={item.href}
                          aria-current={active ? "page" : undefined}
                          aria-label={rail ? item.label : undefined}
                          title={rail ? item.label : undefined}
                          className={cx(
                            "relative flex h-8 items-center gap-2.5 rounded-md text-sm transition-colors",
                            rail ? "justify-center" : "px-2",
                            active ? "bg-accent-soft font-medium text-fg" : "text-fg-2 hover:bg-panel-2 hover:text-fg",
                          )}
                        >
                          {active ? <span aria-hidden className="absolute -left-2 top-1.5 h-5 w-0.5 rounded-full bg-accent-solid" /> : null}
                          <Icon size={16} aria-hidden className={cx("shrink-0", active ? "text-accent" : "text-muted")} />
                          {rail ? null : <span className="truncate">{item.short ?? item.label}</span>}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              ) : null}
            </div>
          );
        })}
      </div>
      <div className={cx("flex shrink-0 border-t border-line p-2", rail ? "justify-center" : "justify-end")}>
        <IconButton label={rail ? "Expand sidebar" : "Collapse sidebar"} aria-expanded={!rail} onClick={() => set("nav", rail ? "full" : "rail")}>
          {rail ? <PanelLeftOpen size={16} aria-hidden /> : <PanelLeftClose size={16} aria-hidden />}
        </IconButton>
      </div>
    </nav>
  );
}

const LIVE_LABEL = {
  live: ["bg-ok-solid", "Live", "Event stream connected"],
  connecting: ["bg-warn-solid animate-pulse", "Connecting", "Connecting to the event stream"],
  reconnecting: ["bg-warn-solid animate-pulse", "Reconnecting", "Event stream lost, reconnecting"],
  off: ["bg-neutral-solid", "Offline", "Event stream off"],
} as const;

function Breadcrumbs() {
  const pathname = usePathname() ?? "/";
  const crumbs = breadcrumbs(pathname);
  return (
    <nav aria-label="Breadcrumb" className="min-w-0">
      <ol className="flex min-w-0 items-center gap-1.5 text-sm">
        {crumbs.map((c, i) => {
          const last = i === crumbs.length - 1;
          return (
            <li key={`${c.label}-${i}`} className="flex min-w-0 items-center gap-1.5">
              {i > 0 ? <ChevronRight size={13} aria-hidden className="shrink-0 text-subtle" /> : null}
              {c.href && !last ? (
                <Link href={c.href} className="truncate text-muted hover:text-fg">
                  {c.label}
                </Link>
              ) : (
                <span className={cx("truncate", last ? "font-medium text-fg" : "text-muted")} aria-current={last ? "page" : undefined}>
                  {c.label}
                </span>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

function TopBar({ onSearch }: { onSearch: () => void }) {
  const { me } = useAuth();
  const live = useLiveStatus();
  const { theme, set } = usePrefs();
  const [dot, label, title] = LIVE_LABEL[live];
  const [mac, setMac] = useState(false);
  useEffect(() => setMac(/Mac|iPhone|iPad/.test(navigator.platform)), []);
  return (
    <header className="flex h-12 shrink-0 items-center gap-4 border-b border-line bg-panel px-4">
      <div className="min-w-0 flex-1">{me ? <Breadcrumbs /> : null}</div>
      {me ? (
        <button
          type="button"
          onClick={onSearch}
          aria-label="Search or jump to"
          aria-keyshortcuts="Control+K Meta+K"
          className="flex h-8 w-56 shrink-0 items-center gap-2 rounded-md border border-line-strong bg-panel-2 px-2.5 text-sm text-muted transition-colors hover:border-control hover:text-fg xl:w-72"
        >
          <Search size={14} aria-hidden />
          <span className="flex-1 truncate text-left">Search or jump to…</span>
          <span className="kbd">{mac ? "⌘" : "Ctrl"}</span>
          <span className="kbd">K</span>
        </button>
      ) : null}
      <div className="flex shrink-0 items-center gap-1.5">
        <div className="mr-1 flex items-center gap-1.5 text-xs text-muted" role="status" aria-live="polite" title={title}>
          <span className={cx("h-2 w-2 rounded-full", dot)} aria-hidden />
          <span>{label}</span>
        </div>
        <IconButton
          label="Switch between the light and dark theme"
          onClick={() => {
            const dark = theme === "system" ? window.matchMedia?.("(prefers-color-scheme: dark)").matches !== false : theme === "dark";
            set("theme", dark ? "light" : "dark");
          }}
        >
          {/* which icon shows is decided in CSS from the scheme in effect, so "system" is right before hydration too */}
          <Sun size={16} aria-hidden className="only-dark" />
          <Moon size={16} aria-hidden className="only-light" />
        </IconButton>
        <UserMenu />
      </div>
    </header>
  );
}

function isTyping(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  return !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable);
}

export function AppShell({ children }: { children: ReactNode }) {
  const { me, loading, error, refresh } = useAuth();
  const pathname = usePathname() ?? "/";
  const [palette, setPalette] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      } else if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !isTyping(e.target)) {
        e.preventDefault();
        setPalette(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // The tab title names the page, so several SentinelCTI tabs can be told apart.
  useEffect(() => {
    const crumbs = breadcrumbs(pathname);
    const page = crumbs.length > 1 ? crumbs.slice(1).map((c) => c.label).join(" · ") : null;
    const group = crumbs.length > 1 && crumbs[0]?.label === "Regional" ? "Regional " : "";
    document.title = page ? `${group}${page} · SentinelCTI` : "SentinelCTI";
  }, [pathname]);

  return (
    <div className="flex h-screen overflow-hidden">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-[80] focus:rounded-md focus:bg-accent-solid focus:px-3 focus:py-1.5 focus:text-on-accent">
        Skip to content
      </a>
      {me ? <Sidebar /> : <div className="w-(--shell-nav) shrink-0 border-r border-line bg-panel" />}
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar onSearch={() => setPalette(true)} />
        <main id="main" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto focus:outline-none">
          <div className="mx-auto w-full max-w-[150rem] px-6 py-5">
            {loading ? (
              <div className="space-y-4" role="status" aria-label="Loading session">
                <Skeleton className="h-7 w-64" />
                <Skeleton className="h-28 w-full" />
                <Skeleton className="h-64 w-full" />
              </div>
            ) : error && !me ? (
              <ErrorState error={error} onRetry={() => void refresh()} />
            ) : (
              children
            )}
          </div>
        </main>
      </div>
      {me ? <CommandPalette open={palette} onClose={() => setPalette(false)} /> : null}
    </div>
  );
}
