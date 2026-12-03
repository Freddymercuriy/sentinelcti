import { forwardRef, type ButtonHTMLAttributes } from "react";
import { cx } from "@/lib/format";

type Variant = "primary" | "secondary" | "danger" | "ghost";
type Size = "sm" | "md";

/**
 * One button for the whole console. A page has at most one primary action in view. `danger` is solid only at the
 * default size (the confirming button of a dialog); small danger buttons, which repeat down table rows, are quiet
 * outlines so a list never becomes a wall of red.
 */
function variantCls(variant: Variant, size: Size): string {
  switch (variant) {
    case "primary":
      return "border-transparent bg-accent-solid text-on-accent hover:bg-accent-hover";
    case "danger":
      return size === "sm"
        ? "border-line-strong bg-transparent text-danger hover:border-danger-line hover:bg-danger-soft"
        : "border-transparent bg-danger-strong text-white hover:bg-danger-solid";
    case "ghost":
      return "border-transparent bg-transparent text-muted hover:bg-panel-3 hover:text-fg";
    default:
      return "border-line-strong bg-panel text-fg hover:bg-panel-2 hover:border-control";
  }
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  busy?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", busy, className, disabled, children, type = "button", ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      className={cx(
        "inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-md border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        size === "sm" ? "h-7 px-2 text-xs" : "h-8 px-3 text-sm",
        variantCls(variant, size),
        className,
      )}
      {...rest}
    >
      {busy ? <span className="h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent" aria-hidden /> : null}
      {children}
    </button>
  );
});

/** Square icon-only button; `label` is its accessible name and tooltip. */
export const IconButton = forwardRef<HTMLButtonElement, Omit<ButtonProps, "variant" | "size"> & { label: string }>(function IconButton(
  { label, className, children, type = "button", ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      aria-label={label}
      title={label}
      className={cx(
        "inline-grid h-8 w-8 shrink-0 place-items-center rounded-md text-muted transition-colors hover:bg-panel-3 hover:text-fg disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
});
