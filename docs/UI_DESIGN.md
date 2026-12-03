# SentinelCTI web UI: audit, design system and decisions

This document records the UI overhaul of 2026-12-04 (branch `feat/ui-overhaul`): what was wrong with the old
interface, the design system that replaced its ad-hoc styling, and every decision taken on the way. The scope is
the web UI only. No backend behaviour, data model or security setting changed, and the UI stays in English.

- Code: `frontend/src/app/globals.css` (tokens), `frontend/src/components/` (shell, primitives, charts).
- Screenshots: `docs/screenshots/ui/before/` and `docs/screenshots/ui/after/` (index in section 12).
- Try it: `cd frontend && npm run mock` and, in a second terminal, `npm run dev:mock`, then open
  <http://localhost:3100>. Press `Ctrl K` for the command palette; the sun/moon button switches the theme.

## 1. How the audit was done

Every page was captured against the mock API (`frontend/mock/server.mjs`, admin role) with headless Chrome:

- 22 pages plus the incident detail, at 1366 × 768 and 1920 × 1080;
- states: loading (API request held open), error (HTTP 500 with a request id), empty (empty page of results), rate
  limited (429 with `Retry-After`), forbidden (403), an open drawer, a form dialog and a delete confirmation;
- the old UI had one theme, so "before" exists in dark only; "after" exists in dark and light;
- the new UI was also checked at 2560 and 3840 px wide, and swept with axe-core (section 9).

The capture scripts drive the system Chrome through `puppeteer-core`. They are not part of the repository, because
they would add a development dependency used once.

## 2. Critique of the old interface

What worked: a clear information architecture (one page per API resource), defanged indicators, permission-gated
actions, a strict CSP, live updates. Those are all kept. The problems were in the presentation layer:

| Area | Finding |
|---|---|
| Theme | Dark only. Colours were raw Tailwind palette classes (`slate-800`, `sky-400`, `red-500`…) repeated in 28 files, so there was nothing to switch and no single place to fix contrast. |
| Severity and status | Severity was told by hue plus an identical dot for every level. Status badges were colour-coded uppercase text with no icon. Red, orange and amber sat close together for red-green colour-blind users. Charts used their own hex values, not the badge colours. |
| Shell | A flat sidebar with Unicode glyphs as icons (they render differently per font and carry no meaning). No search, no breadcrumbs. The header held a session timer, the name, the role and a Log out button in a row. No app icon (`/favicon.ico` was a 404). Every tab was titled the same. |
| Dashboard | Six counters and four charts. Nothing an analyst can act on: no list of the alerts to handle first, no exploited vulnerabilities, no regional incidents, no trend on the counters. Feed health was sorted by name, so a failing feed could sit in the middle. |
| Tables | No sorting anywhere. No density choice. Pagination was a bare "Load more" with no count. Headers were not sticky. At 1366 px the alerts table overflowed and hid the "Last seen" column. Filters could not be cleared in one step on most pages. |
| Filters | The alerts filter card was 190 px tall and mostly empty: two chip rows on the left, three inputs stacked on the right. |
| States | Loading used pulsing bars (fine). Empty states were one grey line ("No alerts match") with no hint what to do next. Errors were readable but visually identical to notices. |
| Forms and dialogs | Layouts differed from dialog to dialog (padding, footer, button order). Destructive buttons were plain ghost buttons in some tables and solid red in others. Toasts could not be dismissed. |
| Charts | Legend text was painted in the series colour (low contrast on dark, unreadable for the yellow series). No text alternative for screen readers. |
| Accessibility | Focus rings were inconsistent (some controls removed the outline). Clickable table rows had no keyboard path on the audit page. Uppercase letter-spaced labels at 11 px hurt legibility. |
| Wide screens | The layout stretched to any width; at 2560 px a table row was a 2 m eye-travel. |

## 3. Design principles

1. **Calm by default, loud only for what needs a person.** Neutral surfaces, one accent, and colour reserved for
   severity and state. A page full of healthy things should look quiet.
2. **One scale for meaning.** A severity or a state looks the same in a badge, a bar, a chart and a counter.
3. **Never colour alone.** Every severity has a shape and its name; every status has an icon and its name.
4. **Density is a choice.** Comfortable rows by default, compact rows one click away, remembered.
5. **Keyboard first-class.** Everything reachable and operable without a mouse; focus always visible.
6. **Nothing new to trust.** No web fonts, no CDN, no telemetry, no inline scripts; the CSP is unchanged.

## 4. Design system

### 4.1 Colour tokens

All colours are CSS custom properties declared once in `globals.css` with `light-dark()`, so one set of utilities
(`bg-panel`, `text-muted`, `border-line`…) serves both modes. Components never name a palette colour.

| Group | Tokens | Use |
|---|---|---|
| Surfaces | `bg`, `panel`, `panel-2`, `panel-3`, `inset`, `scrim` | Page, card, raised row or header, pressed control, code well, dialog backdrop |
| Lines | `line`, `line-strong`, `control` | Dividers, card and popover edges, input borders (3.3:1 or more against the surface) |
| Text | `fg`, `fg-2`, `muted`, `subtle` | Primary, secondary, labels and metadata, placeholders and group titles |
| Accent | `accent`, `accent-solid`, `accent-hover`, `on-accent`, `accent-soft`, `accent-line` | Links and focus, primary button, selection |
| Status tones | `ok`, `warn`, `danger`, `neutral`, `violet`, `magenta`, `orange`, `cyan`, each with `-solid`, `-soft`, `-line` | Text on the tint, the mark or bar, the tint, the tinted border |
| Severity | `sev-critical`, `sev-high`, `sev-medium`, `sev-low`, `sev-info`, each with `-solid` and `-soft` | Badges, score bars, counters, chart series |
| Charts | `chart-1` … `chart-7`, `chart-grid`, `chart-axis` | Categorical series in a fixed order, grid and axis lines |
| Elevation | `shadow-card`, `shadow-pop`, `shadow-dialog` | Cards (light mode only), menus and toasts, dialogs and drawers |

**Theme selection.** `:root { color-scheme: light dark }` follows the operating system. A manual choice is stored in
the `sentinel_theme` cookie and stamped by the server on `<html data-theme>`, which pins `color-scheme`. The owner's
desktop reports a dark preference, so the console opens dark. Switch it with the sun/moon button in the header, in
the account menu (System, Dark, Light) or from the command palette.

**Contrast (WCAG 2.1 AA), computed from the live tokens:**

| Pair | Dark | Light |
|---|---|---|
| `fg` on `panel` | 15.2 | 17.3 |
| `muted` on `panel` / `panel-2` | 7.4 / 6.8 | 6.3 / 5.7 |
| `subtle` on `panel-2` (the weakest text pair) | 5.2 | 4.5 |
| `accent` (links) on `panel` | 8.1 | 6.7 |
| Tone text on its own tint, worst case | 6.0 | 4.8 |
| White on the primary button / the destructive button | 5.0 / 5.2 | 5.6 / 5.4 |
| Input border on `panel` (non-text, needs 3.0) | 3.3 | 3.5 |

Solid tokens (`-solid`) are for marks, bars and chart fills, never for text.

### 4.2 Severity and status scale

One scale, used by badges, score bars, the dashboard counters and the charts:

| Level | Shape | Dark fill | Light fill |
|---|---|---|---|
| Critical | diamond | `#d42a5b` | `#c2185b` |
| High | triangle | `#ee7a30` | `#e5591a` |
| Medium | square | `#f2c029` | `#e0a200` |
| Low | circle | `#3b82f6` | `#1f6fd6` |
| Info | ring | `#a7b0be` | `#9aa3b2` |

The five fills were checked as neighbours in a stack with a palette validator (OKLab distance under simulated
protanopia and deuteranopia). The worst adjacent pair scores 12.9 in dark and 10.9 in light (target: 8 or more), and
16.9 / 16.0 for normal vision (floor: 15). Critical is a magenta-red, not a pure red, which is what separates it
from High for red-green colour-blind users. In light mode the grey and yellow fills are below 3:1 against white;
they are never the only carrier: the shape, the label, the chart legend and the data table carry the level.

Status words from the API map to eight kinds, each with one tone and one icon:

| Kind | Tone | Icon | API words (examples) |
|---|---|---|---|
| Healthy | `ok` | check | `ok`, `online`, `active`, `success`, `resolved`, `published` |
| Degraded | `warn` | warning triangle | `degraded`, `partial`, `missing_key`, `needs_review`, `unreviewed`, `retrying` |
| Offline or failed | `danger` | cross | `offline`, `failing`, `failed`, `error`, `denied`, `dead` |
| In progress | `cyan` | clock | `in_progress`, `pending`, `queued`, `running`, `checking` |
| New | `accent` | dot in circle | `new`, `open` |
| Seen | `violet` | eye | `acknowledged`, `triaged` |
| Accepted risk | `magenta` | shield | `accepted_risk` |
| Idle | `neutral` | dash | `disabled`, `paused`, `closed`, `false_positive`, `suppressed`, `never_run` |

An unknown word renders as a neutral badge with its text, so a new backend status never breaks a page.

### 4.3 Type, spacing, radius

System fonts only (`ui-sans-serif, system-ui…` and `ui-monospace…`): nothing is downloaded.

| Role | Size / weight |
|---|---|
| Page title | 20 px semibold |
| Counter value | 24 px semibold |
| Card title | 14 px semibold; section title 13 px semibold |
| Body, table cells, inputs | 14 px regular, line height 1.45 |
| Labels, table headers, metadata, badges | 12 px medium (sentence case, no letter-spacing) |
| Indicators, ids, hashes, CVE ids | monospace 12 to 13 px, tabular numbers |

- Spacing follows the 4 px grid: 12 px gaps between cards, 16 px card padding, 24 px page gutter.
- Radius: 4 px badges, 6 px controls, 8 px cards, 12 px dialogs.
- Controls: 32 px high, 28 px in table rows and toolbars.
- Table rows: 10 px vertical padding (comfortable) or 5 px (compact), through `--row-py` / `--row-px`.
- Motion: 150 to 200 ms fades and slides for overlays only; all of it is removed under `prefers-reduced-motion`.

### 4.4 Components

`components/ui/`: `Button` and `IconButton`; `Badge`, `SeverityBadge`, `StatusBadge`, `Chip`; `Card`, `Kpi`,
`PageHeader`, `Section`, `Tabs`, `KeyValue`, `ScoreBar`, `JsonViewer`, `IocValue`; `Field`, `Toggle`, `ChipGroup`,
`ListInput`; `Drawer`, `Modal`, confirmation and toasts; `Skeleton`, `EmptyState`, `ErrorState`; and the table kit
(`SortHead`, `useSort`, `TableToolbar`, `DensityToggle`, `TableFooter`).

## 5. Shell

- **Sidebar.** Five groups: Overview, Intelligence, Regional, Automation, Admin. Real icons (lucide), a marker on
  the current page, groups that fold (remembered per browser) and a rail mode that keeps only the icons. Items the
  role cannot open are not rendered, as before.
- **Header.** Breadcrumbs (group, page, and a short id on detail pages), the search trigger, the live-stream state,
  the theme switch and the account menu.
- **Command palette** (`Ctrl K`, `⌘ K` or `/`). Jump to any page the role may open, by name or keyword ("kev",
  "telegram", "api keys"). Typing text offers "Search alerts / IOCs / vulnerabilities / regional incidents for …",
  which opens that list with the search box filled (`?q=`). A CVE id offers "Open CVE-…". It also switches the
  theme and the row density, and logs out. Fully operable with the arrow keys, Enter and Escape.
- **Account menu.** Name, e-mail, roles, time left in the session (a warning chip appears in the header under
  15 minutes), theme, row density, Log out.
- **Tab title** names the page ("Alerts · SentinelCTI"), and there is an app icon.
- A "Skip to content" link is the first focus stop.

## 6. Dashboard

Order follows what a shift lead asks: how bad is it, what do I handle first, is collection healthy.

1. **Counters with trends.** Open alerts as one segmented bar with a link per severity; new alerts in 24 h with a
   14-day sparkline and the change against the previous 7 days; active IOCs; KEV added in 7 days; vulnerable assets;
   open exposures; feeds healthy. Every tile links to its filtered list.
2. **Needs attention.** The six open critical and high alerts, by severity and then risk, with asset, assignee and
   status. A click opens the alert drawer.
3. **Feed health.** Failing and unconfigured feeds first, with a count in the card header.
4. **Alerts by severity** (14 days, stacked, in the severity colours).
5. **Exploited vulnerabilities (KEV).** Entries that affect an asset first, with the affected-asset count, the
   ransomware flag, CVSS and the due date.
6. **Regional incidents.** The five latest, shown only with `regional:read`.
7. IOC ingest by type, the live alert ticker, KEV additions and the exposure trend.

Blocks load independently: one failing request shows an error with Retry in its own card and leaves the rest.
Blocks the role may not read are neither requested nor shown.

## 7. Tables and lists

Every list page uses the same parts:

- **Sorting.** Click a header: ascending, descending, back to the server's order. `aria-sort` reports the state.
  Sorting applies to the rows already loaded, because the API pages by cursor (keyset) and has no sort parameter;
  the header's tooltip says "Sort the loaded rows". Empty values always sort last.
- **Filters.** One bar per page, a "Clear filters" button, and a line that says how many filters are applied.
- **Pagination.** The footer shows how many rows are loaded and holds "Load more" (or says "end of list").
- **Sticky headers.** The table scrolls inside its card (never taller than the viewport), so the header stays.
- **Density.** The toggle above each table switches all tables; remembered in the `sentinel_density` cookie.
- **Row actions** stay inline as text buttons (Edit, Test, Check…); destructive ones are quiet red text until
  hovered and always ask for confirmation.
- **Bulk actions** exist where they did before (exposures: select, select all, "Bulk reset…") and moved into the
  table toolbar next to the selection count.

At 1366 px the sidebar and the cell padding shrink slightly, so the main tables fit without sideways scrolling.

## 8. Details, forms, dialogs, charts and states

- **One layout.** Drawers (details) and modals (forms, confirmation) share a header, a scrolling body and a footer
  with the secondary button on the left of the primary one. Focus moves in, is trapped, and returns on close;
  Escape closes.
- **Validation.** `Field` links its message to the input (`aria-invalid`, `aria-describedby`) and shows an icon
  with the text. Submit buttons stay disabled until the form is valid, as before.
- **Destructive actions** always go through the confirmation dialog, with Cancel focused first. Solid red is kept
  for the button inside a dialog that confirms a destructive or risky step.
- **Toasts** carry an icon and a coloured edge, announce "Done:" or "Error:" to screen readers, can be dismissed,
  and stay 4 s (8 s for errors).
- **Charts.** One Recharts theme built on the tokens (`components/charts/StackedBars.tsx`): thin bars with a
  surface-coloured gap, a recessive grid, a tooltip and legend in text colours (never the series colour), and the
  same code in both modes. Each chart is a `<figure>` whose drawing is hidden from assistive technology and whose
  numbers are in a visually hidden, captioned table. Categorical series use a fixed seven-colour order.
- **Loading.** Skeletons shaped like the content (`role="status"`, "Loading").
- **Empty.** A title, a sentence that says why or what to do, and where it helps a button (Clear filters, New rule,
  Add asset, New channel…).
- **Errors.** 403 becomes "Not permitted", 429 a countdown to Retry, 404 "Not found"; anything else shows the
  message, the request id and Retry.

## 9. Accessibility

- **Automated sweep.** axe-core (rules `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) over all 22 pages and four open
  states (alert drawer, command palette, account menu, source dialog), in dark and light: **no violations**. The
  first run found and fixed: focusable content inside the hidden chart drawings, two buttons whose visible text was
  not in their accessible name, links told from text by colour only, and `aria-expanded` on a table row.
- **Keyboard.** Skip link; visible 2 px focus ring on everything; arrow keys in tabs and in the palette; Enter or
  Space on sort headers; Escape closes overlays and returns focus; the audit log's row details open from a button.
- **Names.** Icon-only buttons have a label and a tooltip; charts, counters and segmented bars have text
  alternatives; landmarks are named (`Main` navigation, `Breadcrumb`, `main`).
- **Contrast.** Section 4.1. Every text pair is 4.5:1 or better in both modes.
- **Motion.** Removed under `prefers-reduced-motion`.
- **Sizes.** Content is fluid from 1366 px and capped at 2400 px, centred, so 2560 px and 4K screens keep readable
  line lengths. Checked at 1366, 1920, 2560 and 3840 px.

## 10. Security and privacy

- **CSP unchanged.** `frontend/src/lib/csp.ts` and the middleware were not touched: scripts still need the
  per-request nonce (`script-src 'self' 'nonce-…' 'strict-dynamic'`), and the production build was verified page by
  page with no CSP violation in the console. The policy already allowed `style-src 'unsafe-inline'` before this
  work (Recharts and Next.js set `style` attributes); nothing new depends on it beyond the same kind of use (bar
  widths). No inline script was added: the theme is applied by the server, not by a script in `<head>`.
- **Preferences in cookies.** `sentinel_theme`, `sentinel_density` and `sentinel_nav` hold one word each
  (`dark`, `compact`, `rail`…), `Path=/; SameSite=Lax`, one year. They are first-party, carry nothing about the
  user, and the server accepts only the listed words (anything else falls back to the default, so a forged cookie
  cannot reach the markup). Folded sidebar groups are kept in `localStorage`.
- **No external requests.** System fonts, icons bundled from `lucide-react`, no CDN, no analytics.
- **Permissions.** Every `can(...)` gate is where it was; the palette and the dashboard add their own (a page or a
  block the role may not read is neither listed nor fetched). The backend still enforces everything.

## 11. Dependencies, bundle size, tests

**New dependency: `lucide-react` 1.87.0** (ISC licence, no dependencies of its own, tree-shaken per icon). It
replaces the Unicode glyphs with one consistent, accessible icon set. `npm audit` stays at 0 vulnerabilities.
Nothing else was added.

**`next build` route sizes**, before (main at `9914aeb`) and after:

| Route | Size before | Size after | First load before | First load after |
|---|---|---|---|---|
| `/` | 144 kB | 145 kB | 258 kB | 262 kB |
| `/_not-found` | 1 kB | 1 kB | 103 kB | 103 kB |
| `/admin/audit` | 4.75 kB | 4.88 kB | 118 kB | 125 kB |
| `/admin/integrations` | 2.54 kB | 2.74 kB | 121 kB | 128 kB |
| `/admin/privacy` | 6.23 kB | 6.12 kB | 120 kB | 127 kB |
| `/admin/users` | 884 B | 3.46 kB | 114 kB | 120 kB |
| `/alerts` | 6.17 kB | 6.54 kB | 124 kB | 131 kB |
| `/assets` | 8.04 kB | 8.2 kB | 122 kB | 129 kB |
| `/channels` | 6.13 kB | 6.3 kB | 124 kB | 131 kB |
| `/exposures` | 7.89 kB | 8.16 kB | 126 kB | 133 kB |
| `/feeds` | 7 kB | 7.05 kB | 120 kB | 128 kB |
| `/iocs` | 6.42 kB | 6.92 kB | 124 kB | 131 kB |
| `/regional` | 2.99 kB | 6.36 kB | 121 kB | 127 kB |
| `/regional/dictionary` | 9.12 kB | 9.14 kB | 123 kB | 130 kB |
| `/regional/incidents/[id]` | 5.75 kB | 4.15 kB | 124 kB | 128 kB |
| `/regional/items` | 4.21 kB | 7.32 kB | 122 kB | 128 kB |
| `/regional/overview` | 3.94 kB | 4.45 kB | 117 kB | 121 kB |
| `/regional/publications` | 6.07 kB | 8.65 kB | 120 kB | 126 kB |
| `/regional/review` | 4.31 kB | 2.73 kB | 122 kB | 127 kB |
| `/regional/settings` | 11.3 kB | 9.34 kB | 125 kB | 130 kB |
| `/regional/sources` | 8.56 kB | 9.54 kB | 126 kB | 134 kB |
| `/reports` | 15.6 kB | 15.7 kB | 129 kB | 136 kB |
| `/rules` | 8.46 kB | 8.59 kB | 126 kB | 133 kB |
| `/vulnerabilities` | 9.53 kB | 9.73 kB | 123 kB | 130 kB |

The bundle shared by all routes is unchanged (102 kB), and so is the middleware (34.5 kB). Each route's first load
grows by 4 to 8 kB: the shell (command palette, account menu, breadcrumbs), the table kit and the icons.

**Tests.** 181 → 245 vitest tests (20 → 25 files). New: preferences (cookies, `<html>` attributes), table sorting
and its header, density, paging footer, command palette (filtering, permissions, keyboard, CVE jump, list search),
account menu, breadcrumbs, sidebar rail, global shortcuts, severity shapes and status icons, trend deltas,
loading/empty/error states, the confirmation dialog, toasts, form validation wiring and the dashboard blocks. No
test was removed. Two existing tests were adapted:

- `lib/severity.test.ts` asserted the hex colour of "critical" (`#ef4444`); the style now exposes a token
  (`var(--color-sev-critical-solid)`), and a test for distinct shapes and the severity order was added;
- `app/regional/regional.test.tsx`: its `next/navigation` mock gained `useSearchParams`, because the incident list
  now reads `?q=`.

## 12. Screenshots

`docs/screenshots/ui/before/` holds the old interface (dark, 1366 px, every page and state).
`docs/screenshots/ui/after/` holds the new one: every page and state at 1366 px in dark and light, and a few
pages at 1920 px. File names are `<page or state>-<theme>-<width>.png`.

| | Before | After (dark) | After (light) |
|---|---|---|---|
| Dashboard | ![](screenshots/ui/before/dashboard-dark-1366.png) | ![](screenshots/ui/after/dashboard-dark-1366.png) | ![](screenshots/ui/after/dashboard-light-1366.png) |
| Alerts | ![](screenshots/ui/before/alerts-dark-1366.png) | ![](screenshots/ui/after/alerts-dark-1366.png) | ![](screenshots/ui/after/alerts-light-1366.png) |
| Regional sources | ![](screenshots/ui/before/regional-sources-dark-1366.png) | ![](screenshots/ui/after/regional-sources-dark-1366.png) | ![](screenshots/ui/after/regional-sources-light-1366.png) |

New states worth a look: `state-command-palette`, `state-user-menu`, `state-alerts-compact`, `state-alerts-sorted`,
`state-nav-rail`, `state-alert-drawer`, `state-rule-editor`, `state-confirm-delete`, `state-toast`,
`state-alerts-empty`, `state-alerts-error`, `state-alerts-ratelimited`, `state-forbidden`.

## 13. Decisions and limits

| Decision | Why |
|---|---|
| Dark and light through `light-dark()` and `color-scheme` | One token set, no duplicated rules, native form controls and scrollbars follow the mode. Needs a browser from 2024 or later (Chrome 123, Firefox 120, Safari 17.5); a SOC console is not used on older ones. |
| Preferences in cookies, applied by the server | The first paint is already right, with no inline script for the CSP to allow. |
| Client-side sorting of loaded rows | The API pages by cursor and has no sort parameter; adding one is a backend change, which is out of scope. The default order is still the server's. |
| No backend change at all | The UI needed no bug fixed in the API. (The CI fix after step 0 was in backend tests only; see the ledger.) |
| Sidebar regrouped: Exposures and Assets under Intelligence | Five groups instead of six; the Regional group keeps its eight pages, with short labels. |
| Small destructive buttons are quiet | A column of solid red buttons in a table drowns the severity colours; the confirmation dialog is the safeguard. |
| `Copy` buttons show only the icon | The word repeated on every row; the button keeps its name ("Copy to clipboard") and tooltip, and confirms with "Copied". |
| Review queue stays a list of cards | Each entry carries a post preview; a table would hide it. |
| Screenshot and audit scripts kept out of the repository | They need `puppeteer-core` and `axe-core`, which nothing else uses. |
| No UI language added | The brief keeps the UI in English. |

Not done, on purpose: server-side sorting and saved filters (backend work), column show/hide, and a mobile layout
(the console targets 1366 px and wider).
