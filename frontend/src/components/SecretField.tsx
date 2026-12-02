"use client";

import { useState } from "react";
import { Button } from "@/components/ui/Button";
import { Field } from "@/components/ui/Form";
import { Mono } from "@/components/ui/Display";

/**
 * Write-only secret: the API never returns secret values, only `has_secret` + a fingerprint. The user can
 * replace it (new value sent once) or, where supported, clear it. The input is never pre-filled.
 */
export function SecretField({
  label,
  hasSecret,
  fingerprint,
  value,
  onChange,
  clearable = false,
  cleared = false,
  onClear,
  hint,
  error,
  placeholder,
}: {
  label: string;
  hasSecret: boolean;
  fingerprint: string | null;
  value: string;
  onChange: (v: string) => void;
  clearable?: boolean;
  cleared?: boolean;
  onClear?: (v: boolean) => void;
  hint?: string;
  error?: string | null;
  placeholder?: string;
}) {
  const [replacing, setReplacing] = useState(!hasSecret);
  if (hasSecret && !replacing) {
    return (
      <div>
        <span className="label">{label}</span>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {cleared ? (
            <span className="text-amber-300">will be cleared on save</span>
          ) : (
            <span className="text-emerald-300">
              configured · <Mono>{fingerprint ?? "????????"}</Mono>
            </span>
          )}
          <Button size="sm" onClick={() => setReplacing(true)}>Replace</Button>
          {clearable && onClear ? (
            <Button size="sm" variant="ghost" onClick={() => onClear(!cleared)}>{cleared ? "Keep" : "Clear"}</Button>
          ) : null}
        </div>
      </div>
    );
  }
  return (
    <Field label={label} hint={hint} error={error}>
      <input
        className="input font-mono"
        type="password"
        autoComplete="new-password"
        spellCheck={false}
        maxLength={4096}
        value={value}
        placeholder={placeholder ?? (hasSecret ? "new value (leave empty to keep the current one)" : "")}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}
