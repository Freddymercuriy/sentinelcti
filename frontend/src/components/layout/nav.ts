import {
  BellRing,
  BookA,
  Bug,
  CircleCheck,
  Crosshair,
  FileChartColumn,
  FileText,
  Flame,
  Globe,
  KeyRound,
  LayoutDashboard,
  Megaphone,
  Plug,
  RadioTower,
  Rss,
  Scale,
  ScrollText,
  Send,
  Server,
  SlidersHorizontal,
  Users,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import type { Permission } from "@/lib/permissions";

export interface NavItem {
  href: string;
  /** Full name: page titles, the command palette and tooltips. */
  label: string;
  /** Name inside its sidebar group and in breadcrumbs, where the group already says "Regional". */
  short?: string;
  perm: Permission;
  icon: LucideIcon;
  /** Extra words the command palette matches. */
  keywords?: string;
}
export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    label: "Overview",
    items: [
      { href: "/", label: "Dashboard", perm: "dashboard:read", icon: LayoutDashboard, keywords: "home overview soc" },
      { href: "/alerts", label: "Alerts", perm: "alerts:read", icon: BellRing, keywords: "triage queue" },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { href: "/iocs", label: "IOCs", perm: "iocs:read", icon: Crosshair, keywords: "indicators ip domain hash url allowlist" },
      { href: "/vulnerabilities", label: "Vulnerabilities", perm: "vulns:read", icon: Bug, keywords: "cve kev cvss" },
      { href: "/exposures", label: "Exposures", perm: "exposures:read", icon: KeyRound, keywords: "breach credentials hibp" },
      { href: "/assets", label: "Assets", perm: "assets:read", icon: Server, keywords: "inventory domains hosts" },
      { href: "/feeds", label: "Feeds", perm: "feeds:read", icon: Rss, keywords: "connectors sources nvd kev otx misp" },
    ],
  },
  {
    label: "Regional",
    items: [
      { href: "/regional/overview", label: "Regional overview", short: "Overview", perm: "regional:read", icon: Globe, keywords: "central asia module status" },
      { href: "/regional", label: "Regional incidents", short: "Incidents", perm: "regional:read", icon: Flame, keywords: "central asia" },
      { href: "/regional/items", label: "Regional items", short: "Items", perm: "regional:read", icon: FileText, keywords: "reports collected" },
      { href: "/regional/review", label: "Publication review", short: "Review queue", perm: "regional:review", icon: CircleCheck, keywords: "approve publish" },
      { href: "/regional/publications", label: "Publications", perm: "regional:read", icon: Send, keywords: "telegram posts digest" },
      { href: "/regional/sources", label: "Regional sources", short: "Sources", perm: "regional:read", icon: RadioTower, keywords: "telegram rss onion candidates" },
      { href: "/regional/dictionary", label: "Region dictionary", short: "Dictionary", perm: "regional:read", icon: BookA, keywords: "terms" },
      { href: "/regional/settings", label: "Regional settings", short: "Settings", perm: "regional:configure", icon: SlidersHorizontal, keywords: "publishing llm image analysis" },
    ],
  },
  {
    label: "Automation",
    items: [
      { href: "/rules", label: "Rules", perm: "rules:read", icon: Workflow, keywords: "alert rules conditions" },
      { href: "/channels", label: "Channels", perm: "channels:read", icon: Megaphone, keywords: "notifications slack email telegram webhook" },
      { href: "/reports", label: "Reports", perm: "reports:read", icon: FileChartColumn, keywords: "pdf schedule" },
    ],
  },
  {
    label: "Admin",
    items: [
      { href: "/admin/integrations", label: "Integrations", perm: "integrations:read", icon: Plug, keywords: "api keys secrets" },
      { href: "/admin/audit", label: "Audit log", perm: "audit:read", icon: ScrollText, keywords: "history verify" },
      { href: "/admin/privacy", label: "Privacy", perm: "privacy:read", icon: Scale, keywords: "retention processing records" },
      { href: "/admin/users", label: "Users", perm: "users:read", icon: Users, keywords: "roles" },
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

export interface Crumb {
  label: string;
  href?: string;
}

/** Breadcrumbs of a path: group, page, then a short name for anything deeper (an incident id). */
export function breadcrumbs(pathname: string): Crumb[] {
  const current = activeHref(pathname);
  if (current === null) return [{ label: "SentinelCTI", href: "/" }];
  for (const group of NAV) {
    const item = group.items.find((i) => i.href === current);
    if (!item) continue;
    const crumbs: Crumb[] = [{ label: group.label }, { label: item.short ?? item.label, href: item.href }];
    const rest = pathname.slice(current.length).split("/").filter(Boolean);
    const tail = rest[rest.length - 1];
    if (tail) crumbs.push({ label: tail.length > 14 ? `${tail.slice(0, 8)}…` : tail });
    return crumbs;
  }
  return [];
}
