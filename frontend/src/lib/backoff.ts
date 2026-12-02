/** Reconnect delay for the live stream: 1s, 2s, 4s… capped at 30s, with ±20% jitter. */
export function backoffDelay(attempt: number, random: () => number = Math.random): number {
  const base = Math.min(30000, 1000 * 2 ** Math.max(0, attempt));
  const jitter = 1 + (random() - 0.5) * 0.4;
  return Math.round(base * jitter);
}
