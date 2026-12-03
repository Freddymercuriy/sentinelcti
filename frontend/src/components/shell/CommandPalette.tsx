"use client";

import { CornerDownLeft, LogOut, Monitor, Moon, Rows3, Search, Sun, type LucideIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { NAV } from "@/components/layout/nav";
import { useAuth } from "@/lib/auth";
import { cx } from "@/lib/format";
import type { Permission } from "@/lib/permissions";
import { usePrefs } from "@/lib/usePrefs";

export interface Command {
  id: string;
  group: "Search" | "Go to" | "Preferences" | "Session";
  label: string;
  hint?: string;
  icon: LucideIcon;
  keywords?: string;
  run: () => void;
}

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;

/** Where a typed query can be searched: each entry opens a list page with the query in its search box. */
export const SEARCH_TARGETS: { perm: Permission; label: string; href: (q: string) => string; icon: LucideIcon }[] = [
  { perm: "alerts:read", label: "alerts", href: (q) => `/alerts?q=${encodeURIComponent(q)}`, icon: NAV[0]!.items[1]!.icon },
  { perm: "iocs:read", label: "IOCs", href: (q) => `/iocs?q=${encodeURIComponent(q)}`, icon: NAV[1]!.items[0]!.icon },
  { perm: "vulns:read", label: "vulnerabilities", href: (q) => `/vulnerabilities?q=${encodeURIComponent(q)}`, icon: NAV[1]!.items[1]!.icon },
  { perm: "regional:read", label: "regional incidents", href: (q) => `/regional?q=${encodeURIComponent(q)}`, icon: NAV[2]!.items[1]!.icon },
];

/** Every word of the query must appear in the label or the keywords (order-free, case-insensitive). */
export function matches(query: string, text: string): boolean {
  const hay = text.toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w));
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const { can, logout } = useAuth();
  const prefs = usePrefs();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const listId = useId();

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActive(0);
    const previous = document.activeElement as HTMLElement | null;
    input.current?.focus();
    return () => previous?.focus?.();
  }, [open]);

  const commands = useMemo<Command[]>(() => {
    const go = (href: string) => () => router.push(href);
    const q = query.trim();
    const out: Command[] = [];
    if (q) {
      if (CVE_RE.test(q) && can("vulns:read")) {
        const cve = q.toUpperCase();
        out.push({ id: "cve", group: "Search", label: `Open ${cve}`, hint: "Vulnerability", icon: SEARCH_TARGETS[2]!.icon, run: go(`/vulnerabilities?cve=${cve}`) });
      }
      for (const t of SEARCH_TARGETS) {
        if (can(t.perm)) out.push({ id: `search-${t.label}`, group: "Search", label: `Search ${t.label} for “${q}”`, icon: Search, run: go(t.href(q)) });
      }
    }
    for (const group of NAV) {
      for (const item of group.items) {
        if (!can(item.perm)) continue;
        if (q && !matches(q, `${item.label} ${group.label} ${item.keywords ?? ""}`)) continue;
        out.push({ id: item.href, group: "Go to", label: item.label, hint: group.label, icon: item.icon, run: go(item.href) });
      }
    }
    const extras: Command[] = [
      { id: "theme-dark", group: "Preferences", label: "Theme: dark", icon: Moon, keywords: "appearance mode night", run: () => prefs.set("theme", "dark") },
      { id: "theme-light", group: "Preferences", label: "Theme: light", icon: Sun, keywords: "appearance mode day", run: () => prefs.set("theme", "light") },
      { id: "theme-system", group: "Preferences", label: "Theme: follow the system", icon: Monitor, keywords: "appearance mode os auto", run: () => prefs.set("theme", "system") },
      {
        id: "density",
        group: "Preferences",
        label: prefs.density === "compact" ? "Tables: comfortable rows" : "Tables: compact rows",
        icon: Rows3,
        keywords: "density spacing",
        run: () => prefs.set("density", prefs.density === "compact" ? "comfortable" : "compact"),
      },
      { id: "logout", group: "Session", label: "Log out", icon: LogOut, keywords: "sign out exit", run: () => void logout() },
    ];
    for (const c of extras) if (!q || matches(q, `${c.label} ${c.keywords ?? ""}`)) out.push(c);
    return out;
  }, [query, can, router, prefs, logout]);

  useEffect(() => setActive(0), [query]);
  useEffect(() => {
    list.current?.querySelector<HTMLElement>('[aria-selected="true"]')?.scrollIntoView?.({ block: "nearest" });
  }, [active]);

  if (!open) return null;
  const run = (c: Command | undefined) => {
    if (!c) return;
    onClose();
    c.run();
  };
  let lastGroup = "";
  return (
    <div className="fixed inset-0 z-[70] flex items-start justify-center px-4 pt-[12vh]">
      <div className="anim-fade absolute inset-0 bg-scrim" onClick={onClose} aria-hidden />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        // a click on a result or on the frame must not take the focus from the input: the arrow keys and Escape live there
        onMouseDown={(e) => {
          if (e.target !== input.current) e.preventDefault();
        }}
        className="anim-rise relative flex max-h-[70vh] w-full max-w-xl flex-col overflow-hidden rounded-xl border border-line-strong bg-panel shadow-dialog">
        <div className="flex items-center gap-2.5 border-b border-line px-4">
          <Search size={16} aria-hidden className="shrink-0 text-muted" />
          <input
            ref={input}
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={commands[active] ? `${listId}-${active}` : undefined}
            aria-label="Search or jump to"
            placeholder="Search alerts, IOCs, CVEs… or jump to a page"
            maxLength={200}
            className="h-12 w-full bg-transparent text-sm text-fg placeholder:text-subtle focus:outline-none"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((i) => (commands.length ? (i + 1) % commands.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((i) => (commands.length ? (i - 1 + commands.length) % commands.length : 0));
              } else if (e.key === "Enter") {
                e.preventDefault();
                run(commands[active]);
              } else if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              } else if (e.key === "Tab") {
                e.preventDefault(); // focus stays in the palette
              }
            }}
          />
          <span className="kbd shrink-0">Esc</span>
        </div>
        <ul ref={list} id={listId} role="listbox" aria-label="Results" className="min-h-0 flex-1 overflow-y-auto p-1.5">
          {commands.length === 0 ? (
            <li role="presentation" className="px-3 py-8 text-center text-sm text-muted">
              Nothing matches “{query.trim()}”.
            </li>
          ) : (
            commands.map((c, i) => {
              const header = c.group !== lastGroup ? c.group : null;
              lastGroup = c.group;
              const Icon = c.icon;
              return (
                <li key={c.id} role="presentation">
                  {header ? <div className="px-2.5 pb-1 pt-2 text-[11px] font-medium text-subtle">{header}</div> : null}
                  <div
                    id={`${listId}-${i}`}
                    role="option"
                    aria-selected={i === active}
                    onMouseMove={() => setActive(i)}
                    onClick={() => run(c)}
                    className={cx("flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm", i === active ? "bg-accent-soft text-fg" : "text-fg-2")}
                  >
                    <Icon size={16} aria-hidden className={cx("shrink-0", i === active ? "text-accent" : "text-muted")} />
                    <span className="min-w-0 flex-1 truncate">{c.label}</span>
                    {c.hint ? <span className="shrink-0 text-xs text-muted">{c.hint}</span> : null}
                    {i === active ? <CornerDownLeft size={13} aria-hidden className="shrink-0 text-muted" /> : null}
                  </div>
                </li>
              );
            })
          )}
        </ul>
        <div className="flex items-center gap-3 border-t border-line bg-panel-2 px-4 py-2 text-xs text-muted">
          <span>
            <span className="kbd">↑</span> <span className="kbd">↓</span> to move
          </span>
          <span>
            <span className="kbd">Enter</span> to open
          </span>
        </div>
      </div>
    </div>
  );
}
