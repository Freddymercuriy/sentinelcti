"use client";

import Link from "next/link";
import { useState } from "react";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { severityRank } from "@/lib/severity";
import { OnionBadge, TelegramBadge, TelegramLink } from "@/components/regional/IncidentBadges";
import { ItemMedia } from "@/components/regional/MediaList";
import { classifierLabel, isOnion, isTelegram, redactionSummary } from "@/lib/regional";
import { REGIONAL_COUNTRIES, REGIONAL_ITEM_STATUSES, type Page, type RegionalCountry, type RegionalItem, type RegionalItemStatus } from "@/lib/types";

const COLUMNS: Column<RegionalItem>[] = [
  { label: "Fetched", sort: (it) => it.fetched_at },
  { label: "Source", sort: (it) => it.source_key },
  { label: "Item", sort: (it) => it.title },
  { label: "Countries", sort: (it) => it.countries.join(", ") },
  { label: "Status", sort: (it) => it.status },
  { label: "Severity", sort: (it) => (it.severity ? severityRank(it.severity) : null) },
  { label: "Classifier", sort: (it) => it.classifier },
  { label: "Incident", sort: (it) => (it.incident_id ? 0 : 1) },
];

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
  const { sorted, sort, toggle } = useSort(items.data?.items, COLUMNS);
  if (!allowed) return <NotPermitted />;
  const reset = () => setCursor(null);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Regional items"
        description={
          <>
            Every masked report fetched from approved Central Asia sources, with its classification and the incident it
            joined. Analysts work from the <Link href="/regional" className="text-accent hover:underline">incident feed</Link>.
          </>
        }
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
        <TableSkeleton rows={10} cols={7} />
      ) : items.data.items.length === 0 ? (
        status || country || source ? (
          <EmptyState title="No items match">No item matches these filters.</EmptyState>
        ) : (
          <EmptyState title="No items yet">Items appear once an approved source is enabled and its connector runs.</EmptyState>
        )
      ) : (
        <div>
          <TableToolbar>{`${items.data.items.length} items on this page${cursor ? " · older page" : " · newest first"}`}</TableToolbar>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {sorted.map((it) => (
                <tr key={it.id} className={tableCls.tr}>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(it.fetched_at)}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{it.source_key}</td>
                  <td className={cx(tableCls.td, "max-w-xl")}>
                    <div className="font-medium">{it.title}</div>
                    {it.snippet ? <div className="line-clamp-2 text-xs text-muted">{it.snippet}</div> : null}
                    <div className="mt-0.5 flex flex-wrap gap-2 text-xs text-muted">
                      {it.canonical_url && !isOnion(it.connector) ? <span className="max-w-md truncate font-mono">{it.canonical_url}</span> : null}
                      {isTelegram(it.connector) ? <><TelegramBadge /><TelegramLink url={it.canonical_url} /></> : null}
                      {isOnion(it.connector) ? <OnionBadge /> : null}
                      {isTelegram(it.connector) && it.has_media ? <Badge title="The post had attachments. Files are never downloaded; photos are analysed only while image analysis is on">media</Badge> : null}
                      {it.is_claim ? <Badge title="Unverified claim by a threat actor">claim</Badge> : null}
                      {it.contains_personal_data ? <Badge title="Personal data was masked before storage">{redactionSummary(it.redaction_counts) || "masked"}</Badge> : null}
                    </div>
                    <ItemMedia itemId={it.id} count={it.media_count ?? 0} />
                  </td>
                  <td className={cx(tableCls.td, "text-xs")}>{it.countries.length ? it.countries.join(", ") : "—"}</td>
                  <td className={tableCls.td}><StatusBadge status={it.status} /></td>
                  <td className={tableCls.td}>{it.severity ? <SeverityBadge severity={it.severity} /> : <span className="text-xs text-muted">—</span>}</td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>
                    <span className="font-mono">{classifierLabel(it.classifier)}</span>
                    {it.classify_note ? <div className="text-muted" title="Why the LLM was not used">{humanize(it.classify_note)}</div> : null}
                  </td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>
                    {it.incident_id ? <Link href={`/regional/incidents/${encodeURIComponent(it.incident_id)}`} className="text-accent hover:underline">Open incident</Link> : <span className="text-muted">—</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </div>
      )}
      <div className="flex gap-2">
        {cursor ? <Button size="sm" onClick={reset}>Newest</Button> : null}
        {items.data?.next_cursor ? <Button size="sm" onClick={() => setCursor(items.data?.next_cursor ?? null)}>Older</Button> : null}
      </div>
    </div>
  );
}
