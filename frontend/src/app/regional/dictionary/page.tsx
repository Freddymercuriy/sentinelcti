"use client";

import { useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader, Section, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { TermForm } from "@/components/regional/TermForm";
import { useAuth } from "@/lib/auth";
import { cx, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { REGIONAL_COUNTRIES, TERM_KINDS, type DictionaryTerm, type DictionaryTestResult, type Page, type RegionalCountry, type TermKind } from "@/lib/types";
import { useAction } from "@/lib/useAction";

function TestBox() {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [text, setText] = useState("");
  const [result, setResult] = useState<DictionaryTestResult | null>(null);
  return (
    <Section title="Test text">
      <p className="mb-2 text-xs text-muted">Runs the matcher on a sample. Nothing is stored or logged.</p>
      <textarea className="input min-h-24 w-full" value={text} maxLength={5000} onChange={(e) => setText(e.target.value)} aria-label="Sample text" />
      <div className="mt-2 flex items-center gap-2">
        <Button
          variant="primary"
          disabled={!text.trim()}
          busy={busy === "test"}
          onClick={async () => {
            const r = await attempt("test", () => client.post<DictionaryTestResult>("/regional/dictionary/test", { text }));
            if (r) setResult(r);
          }}
        >
          Test
        </Button>
        <span className="text-xs text-muted">{text.length}/5000</span>
      </div>
      {result ? (
        <div className="mt-3 space-y-2 text-sm" data-testid="dictionary-test-result">
          <div className="flex flex-wrap gap-2">
            {Object.keys(result.scores).length === 0 ? <span className="text-muted">No match</span> : null}
            {Object.entries(result.scores).map(([country, score]) => (
              <Badge key={country} className={score >= result.threshold ? "border-ok-line bg-ok-soft text-ok" : undefined}>
                {country === "*" ? "region-wide" : country} {score}
              </Badge>
            ))}
            <span className="text-xs text-muted">threshold {result.threshold} · {result.relevant ? "relevant" : "not relevant"}</span>
          </div>
          <ul className="space-y-1">
            {result.matches.map((m, i) => (
              <li key={`${m.term_id}-${i}`} className="text-xs">
                <span className="font-mono">{m.matched}</span> → {m.value} <span className="text-muted">({humanize(m.kind)}, {m.country ?? "region-wide"}, weight {m.weight})</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </Section>
  );
}

const COLUMNS: Column<DictionaryTerm>[] = [
  { label: "Term", sort: (t) => t.value },
  { label: "Kind", sort: (t) => t.kind },
  { label: "Country", sort: (t) => t.country },
  { label: "Weight", sort: (t) => t.weight },
  { label: "Aliases", sort: (t) => t.aliases.length },
  { label: "Status", sort: (t) => (t.enabled ? 0 : 1) },
  { label: "", srLabel: "Actions" },
];

export default function RegionalDictionaryPage() {
  const { client, can } = useAuth();
  const allowed = can("regional:read");
  const edit = can("regional:dictionary");
  const confirm = useConfirm();
  const { run } = useAction();
  const [kind, setKind] = useState<TermKind | "">("");
  const [country, setCountry] = useState<RegionalCountry | "">("");
  const [q, setQ] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const terms = useApiQuery<Page<DictionaryTerm>>(allowed ? "/regional/dictionary" : null, {
    kind: kind || undefined,
    country: country || undefined,
    q: q.trim() || undefined,
    limit: 100,
    cursor: cursor ?? undefined,
  });
  const [editing, setEditing] = useState<DictionaryTerm | null>(null);
  const [creating, setCreating] = useState(false);
  const { sorted, sort, toggle } = useSort(terms.data?.items, COLUMNS);
  if (!allowed) return <NotPermitted />;
  const reset = () => setCursor(null);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Region dictionary"
        description="Countries, cities, domains, organizations and sourced actor names used to decide what is about Central Asia"
        actions={edit ? <Button variant="primary" onClick={() => setCreating(true)}>Add term</Button> : null}
      />
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Kind">
          <select className="input" value={kind} onChange={(e) => { setKind(e.target.value as TermKind | ""); reset(); }}>
            <option value="">All</option>
            {TERM_KINDS.map((k) => <option key={k} value={k}>{humanize(k)}</option>)}
          </select>
        </Field>
        <Field label="Country">
          <select className="input" value={country} onChange={(e) => { setCountry(e.target.value as RegionalCountry | ""); reset(); }}>
            <option value="">All</option>
            {REGIONAL_COUNTRIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </Field>
        <Field label="Search">
          <input className="input" value={q} maxLength={100} onChange={(e) => { setQ(e.target.value); reset(); }} />
        </Field>
      </div>
      {terms.error ? (
        <ErrorState error={terms.error} onRetry={terms.reload} />
      ) : !terms.data ? (
        <TableSkeleton rows={10} cols={6} />
      ) : terms.data.items.length === 0 ? (
        <EmptyState title="No terms match">Change the kind, country or search text{edit ? ", or add the term." : "."}</EmptyState>
      ) : (
        <div>
          <TableToolbar>{`${terms.data.items.length} terms on this page`}</TableToolbar>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {sorted.map((t) => (
                <tr key={t.id} className={tableCls.tr}>
                  <td className={tableCls.td}>
                    <div className="font-medium">{t.value}</div>
                    <div className="font-mono text-xs text-muted">{t.normalized}</div>
                  </td>
                  <td className={cx(tableCls.td, "text-xs")}>{humanize(t.kind)}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{t.country ?? "region-wide"}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{t.weight}</td>
                  <td className={cx(tableCls.td, "max-w-64 text-xs text-muted")}>{t.aliases.join(", ")}</td>
                  <td className={tableCls.td}>
                    {t.enabled ? null : <Badge>disabled</Badge>} {t.seeded ? <Badge title="Seeded: disable instead of deleting">seeded</Badge> : null}
                  </td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                    {edit ? (
                      <>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(t)}>Edit</Button>
                        {!t.seeded ? (
                          <Button size="sm" variant="danger" className="ml-1" onClick={async () => {
                            if (!(await confirm({ title: `Delete "${t.value}"?`, danger: true, confirmLabel: "Delete" }))) return;
                            try {
                              await run(`del-${t.id}`, () => client.del(`/regional/dictionary/${t.id}`), "Term deleted");
                              terms.reload();
                            } catch {
                              /* toasted */
                            }
                          }}>Delete</Button>
                        ) : null}
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </div>
      )}
      <div className="flex gap-2">
        {cursor ? <Button size="sm" onClick={reset}>First page</Button> : null}
        {terms.data?.next_cursor ? <Button size="sm" onClick={() => setCursor(terms.data?.next_cursor ?? null)}>Next page</Button> : null}
      </div>
      <TestBox />
      <TermForm
        open={creating || !!editing}
        term={editing}
        onClose={() => { setCreating(false); setEditing(null); }}
        onSaved={() => { setCreating(false); setEditing(null); terms.reload(); }}
      />
    </div>
  );
}
