"use client";

import { CircleAlert } from "lucide-react";
import { cloneElement, isValidElement, useId, useState, type ReactElement, type ReactNode } from "react";
import { cx } from "@/lib/format";
import { Chip } from "./Badge";

export function Field({
  label,
  hint,
  error,
  children,
  className,
}: {
  label: string;
  hint?: ReactNode;
  error?: string | null;
  children: ReactElement<{ id?: string; "aria-invalid"?: boolean; "aria-describedby"?: string }>;
  className?: string;
}) {
  const id = useId();
  const descId = `${id}-desc`;
  const child = isValidElement(children)
    ? cloneElement(children, {
        id: children.props.id ?? id,
        "aria-invalid": error ? true : undefined,
        "aria-describedby": hint || error ? descId : undefined,
      })
    : children;
  return (
    <div className={className}>
      <label htmlFor={children.props.id ?? id} className="label">
        {label}
      </label>
      {child}
      {error ? (
        <div id={descId} className="mt-1 flex items-start gap-1 text-xs text-danger">
          <CircleAlert size={12} aria-hidden className="mt-0.5 shrink-0" />
          <span>{error}</span>
        </div>
      ) : hint ? (
        <div id={descId} className="mt-1 text-xs text-muted">
          {hint}
        </div>
      ) : null}
    </div>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  disabled,
  title,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={title ?? label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cx(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-40",
        checked ? "border-accent-solid bg-accent-solid" : "border-control bg-panel-3",
      )}
    >
      <span className={cx("inline-block h-3.5 w-3.5 rounded-full bg-white shadow-sm ring-1 ring-black/10 transition-transform", checked ? "translate-x-4" : "translate-x-0.5")} />
    </button>
  );
}

/** Toggle chips for multi-value filters (aria-pressed). */
export function ChipGroup<T extends string>({
  label,
  options,
  value,
  onChange,
  render,
}: {
  label: string;
  options: readonly T[];
  value: T[];
  onChange: (v: T[]) => void;
  render?: (v: T) => ReactNode;
}) {
  return (
    <fieldset className="min-w-0">
      <legend className="label">{label}</legend>
      <div className="flex flex-wrap gap-1">
        {options.map((o) => {
          const on = value.includes(o);
          return (
            <button
              key={o}
              type="button"
              aria-pressed={on}
              onClick={() => onChange(on ? value.filter((v) => v !== o) : [...value, o])}
              className={cx(
                "h-6 rounded-full border px-2.5 text-xs font-medium transition-colors",
                on ? "border-accent-line bg-accent-soft text-accent" : "border-line-strong bg-panel text-muted hover:border-control hover:text-fg",
              )}
            >
              {render ? render(o) : o.replace(/_/g, " ")}
            </button>
          );
        })}
      </div>
    </fieldset>
  );
}

/** Free-text list editor (tags, techniques, recipients). */
export function ListInput({
  label,
  value,
  onChange,
  placeholder,
  mono,
  normalize = (s) => s.trim(),
  validate,
  disabled,
}: {
  label: string;
  value: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
  mono?: boolean;
  normalize?: (s: string) => string;
  validate?: (s: string) => string | null;
  disabled?: boolean;
}) {
  const [draft, setDraft] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const id = useId();
  const add = () => {
    const parts = draft.split(/[,\n]/).map(normalize).filter(Boolean);
    for (const p of parts) {
      const e = validate?.(p);
      if (e) {
        setErr(e);
        return;
      }
    }
    setErr(null);
    onChange(Array.from(new Set([...value, ...parts])));
    setDraft("");
  };
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <div className="flex flex-wrap items-center gap-1">
        {value.map((v) => (
          <Chip key={v} mono={mono} label={v} onRemove={disabled ? undefined : () => onChange(value.filter((x) => x !== v))}>
            {v}
          </Chip>
        ))}
        <input
          id={id}
          className={cx("input min-w-40 flex-1", mono && "font-mono")}
          value={draft}
          disabled={disabled}
          placeholder={placeholder}
          aria-invalid={err ? true : undefined}
          aria-describedby={err ? `${id}-err` : undefined}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              add();
            } else if (e.key === "Backspace" && !draft && value.length) {
              onChange(value.slice(0, -1));
            }
          }}
          onBlur={() => draft && add()}
        />
      </div>
      {err ? (
        <div id={`${id}-err`} className="mt-1 flex items-start gap-1 text-xs text-danger">
          <CircleAlert size={12} aria-hidden className="mt-0.5 shrink-0" />
          <span>{err}</span>
        </div>
      ) : null}
    </div>
  );
}
