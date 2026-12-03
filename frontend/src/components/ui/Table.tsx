"use client";

import { ArrowDown, ArrowUp, ChevronsUpDown, Rows3, Rows4 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { cx, formatNumber } from "@/lib/format";
import { usePrefs } from "@/lib/usePrefs";
import { Button, IconButton } from "./Button";
import { tableCls } from "./Display";

/** A table column: `sort` returns the value rows are ordered by; a column without it is not sortable. */
export interface Column<T> {
  label: string;
  /** Accessible name of a column whose visible label is empty (row actions). */
  srLabel?: string;
  sort?: (row: T) => string | number | null | undefined;
  align?: "left" | "right" | "center";
  className?: string;
}

export interface SortState {
  index: number;
  dir: "asc" | "desc";
}

export function compareValues(a: string | number | null | undefined, b: string | number | null | undefined): number {
  // empty values always sort last, whatever the direction
  if (a == null || a === "") return b == null || b === "" ? 0 : 1;
  if (b == null || b === "") return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), "en", { numeric: true, sensitivity: "base" });
}

export function sortRows<T>(rows: readonly T[], columns: readonly Column<T>[], state: SortState | null): T[] {
  const key = state ? columns[state.index]?.sort : undefined;
  if (!state || !key) return rows as T[];
  const sign = state.dir === "asc" ? 1 : -1;
  return rows
    .map((row, i) => ({ row, i, v: key(row) }))
    .sort((x, y) => {
      const emptyX = x.v == null || x.v === "";
      const emptyY = y.v == null || y.v === "";
      if (emptyX || emptyY) return emptyX === emptyY ? x.i - y.i : emptyX ? 1 : -1;
      return sign * compareValues(x.v, y.v) || x.i - y.i;
    })
    .map((x) => x.row);
}

/**
 * Client-side sorting of the rows already loaded. The server's order (newest first) is the default; a header
 * click sorts ascending, a second descending, a third returns to the server's order.
 */
export function useSort<T>(rows: readonly T[] | null | undefined, columns: readonly Column<T>[]) {
  const [sort, setSort] = useState<SortState | null>(null);
  const sorted = useMemo(() => sortRows(rows ?? (NO_ROWS as readonly T[]), columns, sort), [rows, columns, sort]);
  const toggle = (index: number) =>
    setSort((s) => (s?.index !== index ? { index, dir: "asc" } : s.dir === "asc" ? { index, dir: "desc" } : null));
  return { sorted, sort, toggle };
}

const NO_ROWS: readonly never[] = [];

const ALIGN = { left: "text-left", right: "text-right", center: "text-center" } as const;

export function SortHead<T>({ columns, sort, onSort, leading }: { columns: readonly Column<T>[]; sort: SortState | null; onSort: (index: number) => void; leading?: ReactNode }) {
  return (
    <thead>
      <tr>
        {leading}
        {columns.map((c, i) => {
          const active = sort?.index === i ? sort.dir : null;
          return (
            <th
              key={i}
              scope="col"
              aria-sort={c.sort ? (active === "asc" ? "ascending" : active === "desc" ? "descending" : "none") : undefined}
              className={cx(tableCls.th, ALIGN[c.align ?? "left"], c.className)}
            >
              {c.sort ? (
                <button
                  type="button"
                  onClick={() => onSort(i)}
                  title="Sort the loaded rows"
                  className={cx("-mx-1 inline-flex items-center gap-1 rounded px-1 py-0.5 hover:text-fg", active && "text-fg")}
                >
                  {c.label}
                  {active === "asc" ? <ArrowUp size={12} aria-hidden /> : active === "desc" ? <ArrowDown size={12} aria-hidden /> : <ChevronsUpDown size={12} aria-hidden className="opacity-50" />}
                </button>
              ) : c.label ? (
                c.label
              ) : (
                <span className="sr-only">{c.srLabel ?? "Actions"}</span>
              )}
            </th>
          );
        })}
      </tr>
    </thead>
  );
}

/** Switches every table between comfortable and compact rows (remembered per browser). */
export function DensityToggle() {
  const { density, set } = usePrefs();
  const compact = density === "compact";
  return (
    <IconButton label={compact ? "Comfortable rows" : "Compact rows"} aria-pressed={compact} onClick={() => set("density", compact ? "comfortable" : "compact")}>
      {compact ? <Rows4 size={16} aria-hidden /> : <Rows3 size={16} aria-hidden />}
    </IconButton>
  );
}

/** The line above a table: what is shown on the left, table tools on the right. */
export function TableToolbar({ children, actions }: { children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-2 flex min-h-8 flex-wrap items-center justify-between gap-2">
      <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs text-muted">{children}</div>
      <div className="flex items-center gap-1">
        {actions}
        <DensityToggle />
      </div>
    </div>
  );
}

/** Keyset pagination footer: how many rows are loaded and the button for the next page. */
export function TableFooter({ shown, hasMore, loadingMore, onLoadMore, noun = "rows" }: { shown: number; hasMore: boolean; loadingMore?: boolean; onLoadMore?: () => void; noun?: string }) {
  if (shown === 0) return null;
  return (
    <div className="sticky bottom-0 left-0 flex items-center justify-between gap-3 border-t border-line bg-panel-2 px-(--row-px) py-1.5 text-xs text-muted">
      <span>
        {formatNumber(shown)} {noun} loaded{hasMore ? "" : " · end of list"}
      </span>
      {hasMore && onLoadMore ? (
        <Button size="sm" busy={loadingMore} onClick={onLoadMore}>
          Load more
        </Button>
      ) : null}
    </div>
  );
}
