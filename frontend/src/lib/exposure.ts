import type { ExposureCheckRequest, LawfulBasis } from "./types";
import { LAWFUL_BASES } from "./types";

export interface CheckForm {
  asset_id: string;
  lawful_basis: string;
  purpose: string;
  lia_ref: string;
  consent_ref: string;
}

/** Mirrors core/privacy.py ProcessingBasis: every manual check needs a lawful basis and purpose. */
export function checkFormErrors(f: CheckForm): Partial<Record<keyof CheckForm, string>> {
  const e: Partial<Record<keyof CheckForm, string>> = {};
  if (!(LAWFUL_BASES as readonly string[]).includes(f.lawful_basis)) e.lawful_basis = "Choose the lawful basis for this check";
  const p = f.purpose.trim();
  if (p.length < 10) e.purpose = "Describe the purpose (at least 10 characters)";
  else if (p.length > 500) e.purpose = "Purpose must be at most 500 characters";
  if (f.lawful_basis === "legitimate_interests" && !f.lia_ref.trim()) e.lia_ref = "A legitimate-interests assessment (LIA) reference is required";
  if (f.lawful_basis === "consent" && !f.consent_ref.trim()) e.consent_ref = "A consent record reference is required";
  if (f.lia_ref.trim().length > 100) e.lia_ref = "At most 100 characters";
  if (f.consent_ref.trim().length > 200) e.consent_ref = "At most 200 characters";
  return e;
}

export function toCheckRequest(f: CheckForm): ExposureCheckRequest {
  const body: ExposureCheckRequest = { asset_id: f.asset_id, lawful_basis: f.lawful_basis as LawfulBasis, purpose: f.purpose.trim() };
  if (f.lawful_basis === "legitimate_interests") body.lia_ref = f.lia_ref.trim();
  if (f.lawful_basis === "consent") body.consent_ref = f.consent_ref.trim();
  return body;
}

/** accepted_until must be timezone-aware and within (now, now + 365 days]. */
export function acceptedUntilIso(date: string, now: number = Date.now()): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const iso = `${date}T23:59:59Z`;
  const t = Date.parse(iso);
  if (Number.isNaN(t) || t <= now || t > now + 365 * 86400_000) return null;
  return iso;
}
