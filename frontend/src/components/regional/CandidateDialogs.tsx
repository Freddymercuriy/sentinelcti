"use client";

import { useState } from "react";
import { Button } from "@/components/ui/Button";
import { Field } from "@/components/ui/Form";
import { Modal } from "@/components/ui/Overlay";
import { useAuth } from "@/lib/auth";
import { humanize } from "@/lib/format";
import { legalRefError, sourceKeyError } from "@/lib/regional";
import { PUBLICATION_POLICIES, RELIABILITIES, type CandidateApprove, type PublicationPolicy, type RegionalCandidate, type Reliability } from "@/lib/types";
import { useAction } from "@/lib/useAction";

export function ApproveDialog({ candidate, onClose, onDone }: { candidate: RegionalCandidate | null; onClose: () => void; onDone: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [legalRef, setLegalRef] = useState("");
  const [reliability, setReliability] = useState<Reliability | "">("");
  const [policy, setPolicy] = useState<PublicationPolicy | "">("");
  const [key, setKey] = useState("");
  const refError = legalRefError(legalRef);
  const keyError = key ? sourceKeyError(key) : null;
  const close = () => {
    setLegalRef("");
    setReliability("");
    setPolicy("");
    setKey("");
    onClose();
  };
  return (
    <Modal
      open={!!candidate}
      onClose={close}
      title={candidate ? `Approve ${candidate.name}` : ""}
      footer={
        <>
          <Button onClick={close}>Cancel</Button>
          <Button
            variant="primary"
            disabled={!!refError || !!keyError}
            busy={busy === "approve"}
            onClick={async () => {
              if (!candidate) return;
              const body: CandidateApprove = { legal_ref: legalRef.trim() };
              if (reliability) body.reliability = reliability;
              if (policy) body.publication_policy = policy;
              if (key) body.key = key;
              const done = await attempt("approve", () => client.post(`/regional/candidates/${candidate.id}/approve`, body), "Source registered (disabled)");
              if (done) {
                close();
                onDone();
              }
            }}
          >
            Approve
          </Button>
        </>
      }
    >
      {candidate ? (
        <div className="grid grid-cols-2 gap-3">
          <p className="col-span-2 text-xs text-muted">
            The source is created disabled. It is collected only after an admin enables it and its connector ships. Record the legal basis
            (for example the LIA or legal review reference) that approves collecting it.
          </p>
          <Field label="Legal reference" className="col-span-2" error={legalRef ? refError : null} hint="Required, e.g. LIA-REG-2026-01">
            <input className="input" value={legalRef} onChange={(e) => setLegalRef(e.target.value)} maxLength={64} />
          </Field>
          <Field label="Reliability" hint={`Suggested: ${candidate.suggested_reliability}`}>
            <select className="input" value={reliability} onChange={(e) => setReliability(e.target.value as Reliability | "")}>
              <option value="">Suggested ({candidate.suggested_reliability})</option>
              {RELIABILITIES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <Field label="Publication policy" hint="Default follows the reliability">
            <select className="input" value={policy} onChange={(e) => setPolicy(e.target.value as PublicationPolicy | "")}>
              <option value="">Default</option>
              {PUBLICATION_POLICIES.map((p) => <option key={p} value={p}>{humanize(p)}</option>)}
            </select>
          </Field>
          <Field label="Source key" className="col-span-2" error={keyError} hint={`Default: ${candidate.key}`}>
            <input className="input font-mono" value={key} onChange={(e) => setKey(e.target.value)} maxLength={48} placeholder={candidate.key} />
          </Field>
        </div>
      ) : null}
    </Modal>
  );
}

export function RejectDialog({ candidate, onClose, onDone }: { candidate: RegionalCandidate | null; onClose: () => void; onDone: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [note, setNote] = useState("");
  const ok = note.trim().length > 0 && note.length <= 500;
  return (
    <Modal
      open={!!candidate}
      onClose={onClose}
      title={candidate ? `Reject ${candidate.name}` : ""}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="danger"
            disabled={!ok}
            busy={busy === "reject"}
            onClick={async () => {
              if (!candidate) return;
              const done = await attempt("reject", () => client.post(`/regional/candidates/${candidate.id}/reject`, { note: note.trim() }), "Candidate rejected");
              if (done) {
                setNote("");
                onDone();
              }
            }}
          >
            Reject
          </Button>
        </>
      }
    >
      <Field label="Reason" hint="Required, at most 500 characters">
        <textarea className="input min-h-24" value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />
      </Field>
    </Modal>
  );
}
