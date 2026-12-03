"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { ConfidenceBadge, IncidentFlags } from "@/components/regional/IncidentBadges";
import { SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize, timeAgo } from "@/lib/format";
import { useCursorList, useDebounced } from "@/lib/hooks";
import { INCIDENT_SEARCH_MAX, incidentCountries, incidentQuery, incidentSources, type IncidentFilterState } from "@/lib/regional";
import { SEVERITIES, severityRank } from "@/lib/severity";
import {
  REGIONAL_CATEGORIES,
  REGIONAL_COUNTRIES,
  REGIONAL_REVIEW_STATUSES,
  type RegionalCategory,
  type RegionalCountry,
  type RegionalIncident,
  type RegionalReviewStatus,
  type Severity,
} from "@/lib/types";

const INITIAL: IncidentFilterState = { country: "", category: "", severity: "", source: "", reviewStatus: "", globalCritical: "", q: "" };

const COLUMNS: Column<RegionalIncident>[] = [
  { label: "Incident", sort: (i) => i.title },
  { label: "Countries", sort: (i) => incidentCountries(i) },
  { label: "Category", sort: (i) => i.category },
  { label: "Severity", sort: (i) => severityRank(i.severity) },
  { label: "Confidence" },
  { label: "Sources", sort: (i) => incidentSources(i) },
  { label: "Review", sort: (i) => i.review_status },
  { label: "Last seen", sort: (i) => i.last_seen_at },
];

function RegionalIncidentsView({ initialQ }: { initialQ: string }) {
  const { can } = useAuth();
  const allowed = can("regional:read");
  const [filters, setFilters] = useState<IncidentFilterState>({ ...INITIAL, q: initialQ });
  const set = (patch: Partial<IncidentFilterState>) => setFilters((f) => ({ ...f, ...patch }));
  const dq = useDebounced(filters.q);
  const dSource = useDebounced(filters.source);
  const query = useMemo(() => incidentQuery({ ...filters, q: dq, source: dSource }), [filters, dq, dSource]);
  const list = useCursorList<RegionalIncident>(allowed ? "/regional/incidents" : null, query);
  const filtered = Object.values(filters).some((v) => v !== "");
  const active = Object.values(filters).filter((v) => v !== "").length;
  const { sorted, sort, toggle } = useSort(list.items, COLUMNS);
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader
        title="Regional incidents"
        description="Incidents clustered from approved Central Asia sources, newest activity first. Incidents reviewed as irrelevant are hidden unless you filter for them."
      />
      <div className="card mb-3 flex flex-wrap items-end gap-3 p-3">
        <Field label="Search title" className="min-w-56 flex-1">
          <input className="input" type="search" maxLength={INCIDENT_SEARCH_MAX} value={filters.q} onChange={(e) => set({ q: e.target.value })} placeholder="ransomware, Tashkent…" />
        </Field>
        <Field label="Country">
          <select className="input" value={filters.country} onChange={(e) => set({ country: e.target.value as RegionalCountry | "" })}>
            <option value="">All</option>
            {REGIONAL_COUNTRIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </Field>
        <Field label="Category">
          <select className="input" value={filters.category} onChange={(e) => set({ category: e.target.value as RegionalCategory | "" })}>
            <option value="">All</option>
            {REGIONAL_CATEGORIES.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}
          </select>
        </Field>
        <Field label="Severity">
          <select className="input" value={filters.severity} onChange={(e) => set({ severity: e.target.value as Severity | "" })}>
            <option value="">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </Field>
        <Field label="Source key">
          <input className="input w-40 font-mono" value={filters.source} maxLength={48} onChange={(e) => set({ source: e.target.value.trim() })} />
        </Field>
        <Field label="Review status">
          <select className="input" value={filters.reviewStatus} onChange={(e) => set({ reviewStatus: e.target.value as RegionalReviewStatus | "" })}>
            <option value="">Default (hides irrelevant)</option>
            {REGIONAL_REVIEW_STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
          </select>
        </Field>
        <Field label="Scope">
          <select className="input" value={filters.globalCritical} onChange={(e) => set({ globalCritical: e.target.value as IncidentFilterState["globalCritical"] })}>
            <option value="">All incidents</option>
            <option value="true">Global critical only</option>
            <option value="false">Regional only</option>
          </select>
        </Field>
        <Button size="sm" variant="ghost" onClick={() => setFilters(INITIAL)}>Clear</Button>
      </div>
      <TableToolbar>{active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All incidents, newest activity first"}</TableToolbar>
      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={8}><TableSkeleton rows={10} cols={6} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr>
                  <td colSpan={8}>
                    {filtered ? (
                      <EmptyState title="No incidents match" action={<Button size="sm" onClick={() => setFilters(INITIAL)}>Clear filters</Button>}>No incident matches these filters. Clear them to see the whole feed.</EmptyState>
                    ) : (
                      <EmptyState title="No incidents yet">Incidents appear once relevant items from enabled sources are classified and clustered.</EmptyState>
                    )}
                  </td>
                </tr>
              ) : (
                sorted.map((i) => (
                  <tr key={i.id} className={tableCls.tr}>
                    <td className={cx(tableCls.td, "max-w-xl")}>
                      <Link href={`/regional/incidents/${encodeURIComponent(i.id)}`} className="font-medium text-accent hover:underline">{i.title}</Link>
                      {i.is_claim || i.global_critical || i.telegram || i.onion ? <div className="mt-1 flex flex-wrap gap-1"><IncidentFlags incident={i} /></div> : null}
                    </td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{incidentCountries(i)}</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{humanize(i.category)}</td>
                    <td className={tableCls.td}><SeverityBadge severity={i.severity} /></td>
                    <td className={tableCls.td}><ConfidenceBadge incident={i} /></td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{incidentSources(i)}</td>
                    <td className={tableCls.td}><StatusBadge status={i.review_status} /></td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")} title={formatDateTime(i.last_seen_at)}>{timeAgo(i.last_seen_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="incidents" />
        </div>
      )}
    </div>
  );
}

export default function RegionalIncidentsPage() {
  return (
    <Suspense fallback={<TableSkeleton />}>
      <RegionalIncidentsRoute />
    </Suspense>
  );
}

/** ?q= (a search from the command palette) fills the title search; a new address remounts the view. */
function RegionalIncidentsRoute() {
  const q = useSearchParams()?.get("q") ?? "";
  return <RegionalIncidentsView key={q} initialQ={q.slice(0, INCIDENT_SEARCH_MAX)} />;
}
