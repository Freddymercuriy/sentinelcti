"use client";

import { useState } from "react";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { redactionSummary } from "@/lib/regional";
import { REGIONAL_COUNTRIES, REGIONAL_ITEM_STATUSES, type Page, type RegionalCountry, type RegionalItem, type RegionalItemStatus } from "@/lib/types";

export default function RegionalItemsPage() {
  const { can } = useAuth();
  const allowed = can("regional:read");
  const [status, setStatus] = useState<RegionalItemStatus | "">("");
  const [country, setCountry] = useState<RegionalCountry | "">("");
  const [source, setSource] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const items = useApiQuery<Page<RegionalItem>>(allowed ? "/regional/items" : null, {
    status: status || undefined,
    country: country || undefined,
    source: /^[a-z0-9][a-z0-9_]{0,47}$/.test(source) ? source : undefined,
    limit: 50,
    cursor: cursor ?? undefined,
  });
  if (!allowed) return <NotPermitted />;
  const reset = () => setCursor(null);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Regional feed"
        description="Masked items from approved Central Asia sources. Classification, region filtering and the analyst feed arrive in the next stage."
      />
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Status">
          <select className="input" value={status} onChange={(e) => { setStatus(e.target.value as RegionalItemStatus | ""); reset(); }}>
            <option value="">All</option>
            {REGIONAL_ITEM_STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
          </select>
        </Field>
        <Field label="Country">
          <select className="input" value={country} onChange={(e) => { setCountry(e.target.value as RegionalCountry | ""); reset(); }}>
            <option value="">All</option>
            {REGIONAL_COUNTRIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </Field>
        <Field label="Source key">
          <input className="input font-mono" value={source} maxLength={48} onChange={(e) => { setSource(e.target.value.trim()); reset(); }} />
        </Field>
      </div>
      {items.error ? (
        <ErrorState error={items.error} onRetry={items.reload} />
      ) : !items.data ? (
        <TableSkeleton rows={10} cols={5} />
      ) : items.data.items.length === 0 ? (
        <EmptyState title="No items yet">Items appear once an approved source is enabled and its connector runs.</EmptyState>
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead>
              <tr>{["Fetched", "Source", "Item", "Countries", "Status", "Severity"].map((h) => <th key={h} className={tableCls.th}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {items.data.items.map((it) => (
                <tr key={it.id} className={tableCls.tr}>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(it.fetched_at)}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{it.source_key}</td>
                  <td className={cx(tableCls.td, "max-w-xl")}>
                    <div className="font-medium">{it.title}</div>
                    {it.snippet ? <div className="line-clamp-2 text-xs text-muted">{it.snippet}</div> : null}
                    <div className="mt-0.5 flex flex-wrap gap-2 text-xs text-muted">
                      {it.canonical_url ? <span className="max-w-md truncate font-mono">{it.canonical_url}</span> : null}
                      {it.contains_personal_data ? <Badge title="Personal data was masked before storage">{redactionSummary(it.redaction_counts) || "masked"}</Badge> : null}
                    </div>
                  </td>
                  <td className={cx(tableCls.td, "text-xs")}>{it.countries.length ? it.countries.join(", ") : "—"}</td>
                  <td className={tableCls.td}><StatusBadge status={it.status} /></td>
                  <td className={tableCls.td}>{it.severity ? <SeverityBadge severity={it.severity} /> : <span className="text-xs text-muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="flex gap-2">
        {cursor ? <Button size="sm" onClick={reset}>Newest</Button> : null}
        {items.data?.next_cursor ? <Button size="sm" onClick={() => setCursor(items.data?.next_cursor ?? null)}>Older</Button> : null}
      </div>
    </div>
  );
}
