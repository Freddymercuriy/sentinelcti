import type { Permission } from "@/lib/permissions";

export interface NavItem {
  href: string;
  label: string;
  perm: Permission;
  icon: string;
}
export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    label: "Overview",
    items: [
      { href: "/", label: "Dashboard", perm: "dashboard:read", icon: "▦" },
      { href: "/alerts", label: "Alerts", perm: "alerts:read", icon: "◆" },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { href: "/iocs", label: "IOCs", perm: "iocs:read", icon: "◎" },
      { href: "/vulnerabilities", label: "Vulnerabilities", perm: "vulns:read", icon: "⚑" },
      { href: "/feeds", label: "Feeds", perm: "feeds:read", icon: "≋" },
    ],
  },
  {
    label: "Regional",
    items: [
      { href: "/regional/overview", label: "Regional overview", perm: "regional:read", icon: "◧" },
      { href: "/regional", label: "Regional incidents", perm: "regional:read", icon: "◉" },
      { href: "/regional/items", label: "Regional items", perm: "regional:read", icon: "◈" },
      { href: "/regional/review", label: "Publication review", perm: "regional:review", icon: "✓" },
      { href: "/regional/publications", label: "Publications", perm: "regional:read", icon: "➤" },
      { href: "/regional/sources", label: "Regional sources", perm: "regional:read", icon: "⌖" },
      { href: "/regional/dictionary", label: "Region dictionary", perm: "regional:read", icon: "Ⓐ" },
      { href: "/regional/settings", label: "Regional settings", perm: "regional:configure", icon: "⚙" },
    ],
  },
  { label: "Exposure", items: [{ href: "/exposures", label: "Exposures", perm: "exposures:read", icon: "⚠" }] },
  {
    label: "Automation",
    items: [
      { href: "/rules", label: "Rules", perm: "rules:read", icon: "⚙" },
      { href: "/channels", label: "Channels", perm: "channels:read", icon: "➶" },
      { href: "/reports", label: "Reports", perm: "reports:read", icon: "▤" },
    ],
  },
  { label: "Inventory", items: [{ href: "/assets", label: "Assets", perm: "assets:read", icon: "▣" }] },
  {
    label: "Admin",
    items: [
      { href: "/admin/integrations", label: "Integrations", perm: "integrations:read", icon: "⌘" },
      { href: "/admin/audit", label: "Audit log", perm: "audit:read", icon: "☰" },
      { href: "/admin/privacy", label: "Privacy", perm: "privacy:read", icon: "⚖" },
      { href: "/admin/users", label: "Users", perm: "users:read", icon: "☺" },
    ],
  },
];

export function isActive(pathname: string, href: string): boolean {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}

/** The nav entry to highlight: the longest matching href, so "/regional" stays off on "/regional/sources". */
export function activeHref(pathname: string, hrefs: readonly string[] = NAV.flatMap((g) => g.items.map((i) => i.href))): string | null {
  let best: string | null = null;
  for (const href of hrefs) if (isActive(pathname, href) && (best === null || href.length > best.length)) best = href;
  return best;
}
