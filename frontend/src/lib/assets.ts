import type { Asset } from "./types";
import { NETWORK_ASSET_TYPES } from "./types";

export type MonitorFlag = "monitor_hibp" | "monitor_asm" | "monitor_brand";

/** Why a monitoring toggle is unavailable (mirrors assets.py: verified + suitable type), or null when allowed. */
export function monitorBlocker(a: Asset, flag: MonitorFlag): string | null {
  if (!a.verified) return "Verify ownership of this asset first";
  if (flag === "monitor_hibp" && a.type !== "domain") return "Breach monitoring applies to domains only";
  if (flag === "monitor_asm" && !NETWORK_ASSET_TYPES.includes(a.type)) return "Attack-surface monitoring applies to network assets";
  if (flag === "monitor_brand" && a.type !== "domain" && a.type !== "brand") return "Brand monitoring applies to domains and brands";
  return null;
}
