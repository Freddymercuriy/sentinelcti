/**
 * Content-Security-Policy and companion headers (ARCHITECTURE §4.4).
 *
 * Scripts: only same-origin plus scripts carrying the per-request nonce; 'strict-dynamic' lets those trusted
 * scripts load their chunks. 'unsafe-eval' exists only in `next dev` (React's dev tooling needs it).
 * Styles: 'unsafe-inline' is kept for style attributes, which Recharts and Next's style injection rely on.
 * Style injection cannot execute script, and script-src stays strict.
 */
export function buildCsp(nonce: string, opts: { dev: boolean }): string {
  const script = ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"];
  if (opts.dev) script.push("'unsafe-eval'");
  return [
    "default-src 'self'",
    `script-src ${script.join(" ")}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "worker-src 'self' blob:",
    "manifest-src 'self'",
  ].join("; ");
}

export function securityHeaders(): Record<string, string> {
  return {
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy":
      "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=(), browsing-topics=()",
  };
}

/** 128-bit random nonce, base64 encoded (Web Crypto works in both the edge runtime and Node). */
export function makeNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
