"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { Field, ListInput, Toggle } from "@/components/ui/Form";
import { Modal } from "@/components/ui/Overlay";
import { useAuth } from "@/lib/auth";
import { humanize } from "@/lib/format";
import { sourceRefError } from "@/lib/regional";
import { REGIONAL_COUNTRIES, TERM_KINDS, type DictionaryTerm, type DictionaryTermInput, type RegionalCountry, type TermKind } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const EMPTY: DictionaryTermInput = { kind: "keyword", value: "", country: null, weight: 50, aliases: [], enabled: true, source_ref: null };

/** Create (``term`` null) or edit a dictionary term. ``kind`` is fixed once created. */
export function TermForm({ open, term, onClose, onSaved }: { open: boolean; term: DictionaryTerm | null; onClose: () => void; onSaved: (t: DictionaryTerm) => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [form, setForm] = useState<DictionaryTermInput>(EMPTY);
  useEffect(() => {
    if (!open) return;
    setForm(
      term
        ? { kind: term.kind, value: term.value, country: term.country, weight: term.weight, aliases: term.aliases, enabled: term.enabled, source_ref: term.source_ref }
        : EMPTY,
    );
  }, [open, term]);
  const errors = {
    value: form.value.trim() && form.value.length <= 200 ? null : "1-200 characters",
    weight: Number.isInteger(form.weight) && form.weight >= 1 && form.weight <= 100 ? null : "1-100",
    source_ref: sourceRefError(form.kind, form.source_ref ?? ""),
  };
  const valid = Object.values(errors).every((e) => !e);
  const save = async () => {
    const body = { ...form, value: form.value.trim(), source_ref: form.source_ref?.trim() || null };
    const saved = term
      ? await attempt("save", () => client.patch<DictionaryTerm>(`/regional/dictionary/${term.id}`, { value: body.value, country: body.country, weight: body.weight, aliases: body.aliases, enabled: body.enabled, ...(body.source_ref ? { source_ref: body.source_ref } : {}) }), "Term updated")
      : await attempt("save", () => client.post<DictionaryTerm>("/regional/dictionary", body), "Term added");
    if (saved) onSaved(saved);
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={term ? `Edit term: ${term.value}` : "Add a dictionary term"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!valid} busy={busy === "save"} onClick={() => void save()}>
            Save
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Kind">
          <select className="input" value={form.kind} disabled={!!term} onChange={(e) => setForm({ ...form, kind: e.target.value as TermKind })}>
            {TERM_KINDS.map((k) => <option key={k} value={k}>{humanize(k)}</option>)}
          </select>
        </Field>
        <Field label="Country" hint="Empty = region-wide">
          <select className="input" value={form.country ?? ""} onChange={(e) => setForm({ ...form, country: (e.target.value || null) as RegionalCountry | null })}>
            <option value="">Region-wide</option>
            {REGIONAL_COUNTRIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </Field>
        <Field label="Value" error={form.value ? errors.value : null} className="col-span-2">
          <input className="input" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} maxLength={200} />
        </Field>
        <Field label="Weight" hint="Ambiguous words: keep low (5-15)" error={errors.weight}>
          <input className="input" type="number" min={1} max={100} value={form.weight} onChange={(e) => setForm({ ...form, weight: Number(e.target.value) })} />
        </Field>
        <label className="flex items-center gap-2 self-end pb-2 text-sm">
          <Toggle label="Term enabled" checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} /> Enabled
        </label>
        <Field label="Source reference" className="col-span-2" error={errors.source_ref} hint="The published report that names this actor or campaign">
          <input className="input" value={form.source_ref ?? ""} onChange={(e) => setForm({ ...form, source_ref: e.target.value })} maxLength={500} />
        </Field>
        <div className="col-span-2">
          <ListInput label="Aliases" value={form.aliases} onChange={(v) => setForm({ ...form, aliases: v })} placeholder="Add an alias and press Enter" />
        </div>
      </div>
    </Modal>
  );
}
