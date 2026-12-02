import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import type { Me, Permission } from "@/lib/permissions";
import { imageKindLabel, imageSummary } from "@/lib/regional";
import type { RegionalIncidentDetail, RegionalItem, RegionalItemDetail, RegionalMedia, RegionalSettings } from "@/lib/types";
import RegionalIncidentPage from "./incidents/[id]/page";
import RegionalItemsPage from "./items/page";
import RegionalSettingsPage from "./settings/page";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "inc-1" }) }));

const READ: Permission[] = ["regional:read"];
const me = (role: string, permissions: Permission[]): Me => ({
  user: { id: "u1", kind: "user", display_name: `Example ${role}`, email: null },
  roles: [role],
  permissions,
  csrf_token: "csrf-1",
  session_expires_at: null,
  idle_timeout_seconds: null,
});
const viewer = me("viewer", READ);
const admin = me("admin", [...READ, "regional:review", "regional:configure"]);

const settings: RegionalSettings = {
  publication_policy_by_reliability: { A: "auto", B: "auto", C: "auto_labeled", D: "auto_labeled", E: "review", F: "review" },
  thresholds: { immediate_min_severity: "high", region_min_score: 40, region_borderline_score: 20 },
  digest: { time: "09:00", timezone: "Asia/Tashkent", enabled: true },
  global_critical_enabled: true,
  llm: { enabled: false, telegram_content_allowed: false, daily_budget_usd: 0, telegram_legal_ref: null, provider: "ollama", model: null, max_daily_calls: 500 },
  publishing: { enabled: false, enabled_at: null, auto_llm_summary: false },
  media: { enabled: false, vision_enabled: false },
  updated_by: null,
  updated_at: "2026-12-02T09:00:00+00:00",
};

const media = (fields: Partial<RegionalMedia>): RegionalMedia => ({
  sha256: "a".repeat(64),
  mime: "image/png",
  width: 1280,
  height: 720,
  status: "done",
  note: null,
  image_kind: null,
  ocr_text: null,
  ocr_langs: null,
  contains_personal_data: false,
  description_uz: null,
  visible_domains: [],
  visible_orgs: [],
  visible_actors: [],
  vision_model: null,
  quarantined: false,
  stored_until: null,
  created_at: "2026-12-02T08:00:00+00:00",
  ...fields,
});
const defacement = media({
  image_kind: "defacement",
  ocr_text: "HACKED BY EXAMPLE TEAM\nportal.example.kg contact [EMAIL]",
  ocr_langs: "rus+eng+uzb+uzb_cyrl+kaz+kir+tgk",
  description_uz: "Bosh sahifa o'rniga xakerlar guruhining xabari qo'yilgan.",
  visible_domains: ["portal.example.kg"],
  visible_actors: ["Example Team"],
  vision_model: "example-model:7b",
  quarantined: true,
  stored_until: "2026-12-09T08:00:00+00:00",
});
// as a viewer sees it: the OCR text of a personal-data image is withheld by the API
const passport = media({ sha256: "b".repeat(64), mime: "image/jpeg", width: 1024, height: 768, note: "mrz", contains_personal_data: true });
const bomb = media({ sha256: "c".repeat(64), width: null, height: null, status: "rejected", note: "decode_decompression_bomb" });

const item: RegionalItem = {
  id: "item-1",
  source_key: "example_tg",
  title: "Bishkek municipal portal defaced",
  snippet: "The front page was replaced.",
  canonical_url: "https://t.me/example_channel/101",
  language: null,
  published_at: "2026-12-02T07:00:00+00:00",
  fetched_at: "2026-12-02T07:05:00+00:00",
  last_seen_at: "2026-12-02T07:05:00+00:00",
  status: "needs_review",
  countries: ["KG"],
  category: "defacement",
  severity: "medium",
  contains_personal_data: false,
  redaction_counts: {},
  incident_id: "inc-1",
  is_claim: null,
  classifier: "rules",
  classify_note: "telegram_gate",
  connector: "telegram_web",
  has_media: true,
  media_count: 3,
};
const detail: RegionalIncidentDetail = {
  id: "inc-1",
  title: "Defacement of municipal sites in Bishkek",
  category: "defacement",
  severity: "medium",
  countries: ["KG"],
  sectors: ["government"],
  actors: [],
  cves: [],
  is_claim: false,
  global_critical: false,
  confidence: 0.3,
  source_count: 1,
  independent_source_count: 1,
  review_status: "unreviewed",
  victim_disclosure: "sector_only",
  summary_uz: null,
  summary_source: null,
  first_seen_at: "2026-12-02T07:05:00+00:00",
  last_seen_at: "2026-12-02T07:05:00+00:00",
  telegram: true,
  iocs: [],
  mentions: [],
  confidence_breakdown: [],
  cve_links: [],
  claimed_victim: null,
  review_note: null,
  reviewed_by: null,
  reviewed_at: null,
  items: [
    {
      id: item.id, source_key: item.source_key, title: item.title, snippet: item.snippet, canonical_url: item.canonical_url, language: null,
      published_at: item.published_at, fetched_at: item.fetched_at, status: item.status, countries: item.countries, category: item.category,
      severity: item.severity, is_claim: null, classifier: "rules", contains_personal_data: false, connector: "telegram_web", has_media: true,
      media: [defacement, passport, bomb],
    },
  ],
  sources: [],
};

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

// a route value may be a function of the request body (echoing PUTs)
function setup(user: Me, routes: Record<string, unknown>) {
  const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = (String(url).split("?")[0] ?? "").replace("/api/v1", "");
    const key = `${init?.method ?? "GET"} ${path}`;
    if (!(key in routes)) return jsonRes({ error: { code: "not_found", message: key } }, 404);
    const value = routes[key];
    return jsonRes(typeof value === "function" ? value(init?.body ? JSON.parse(String(init.body)) : undefined) : value);
  });
  const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
  const wrap = (ui: ReactNode) =>
    render(
      <AuthProvider client={client} initialMe={user}>
        <ToastProvider>
          <ConfirmProvider>{ui}</ConfirmProvider>
        </ToastProvider>
      </AuthProvider>,
    );
  return { fetchImpl, wrap };
}

function callsTo(fetchImpl: ReturnType<typeof vi.fn>, method: string, path: string) {
  return fetchImpl.mock.calls
    .filter(([u, i]) => String(u).split("?")[0]?.endsWith(path) && ((i as RequestInit | undefined)?.method ?? "GET") === method)
    .map(([, i]) => ((i as RequestInit).body ? JSON.parse(String((i as RequestInit).body)) : undefined));
}

describe("image analysis helpers", () => {
  it("labels kinds and formats without a URL or a path", () => {
    expect(imageKindLabel("screenshot_leak_claim")).toBe("screenshot leak claim");
    expect(imageKindLabel(null)).toBe("image");
    expect(imageSummary(defacement)).toBe("PNG 1280×720");
    expect(imageSummary(bomb)).toBe("PNG");
  });
});

describe("incident page: analysed images", () => {
  it("shows what was derived from each image and never the image", async () => {
    const { wrap } = setup(viewer, { "GET /regional/incidents/inc-1": detail });
    const { container } = wrap(<RegionalIncidentPage />);
    const list = await screen.findByRole("list", { name: "Images of report example_tg" });
    const [first, second, third] = within(list).getAllByRole("listitem");
    expect(within(first!).getByText("defacement")).toBeInTheDocument();
    expect(within(first!).getByText(/HACKED BY EXAMPLE TEAM/)).toHaveTextContent("[EMAIL]");
    expect(within(first!).getByText(detail.items[0]!.media[0]!.description_uz!)).toHaveAttribute("lang", "uz-Latn");
    expect(within(first!).getByText("portal.example.kg")).toBeInTheDocument();
    expect(within(first!).getByText("Example Team")).toBeInTheDocument();
    expect(within(first!).getByText(/quarantined until/)).toBeInTheDocument();
    expect(within(second!).getByText("personal data")).toBeInTheDocument();
    expect(within(second!).getByText(/OCR text hidden/)).toBeInTheDocument();
    expect(within(second!).getByText("mrz")).toBeInTheDocument();
    expect(within(third!).getByText("rejected")).toBeInTheDocument();
    expect(within(third!).getByText("decode_decompression_bomb")).toBeInTheDocument();
    // derived fields only: no <img>, no link to an image, no hash in a URL
    expect(container.querySelector("img")).toBeNull();
    expect(Array.from(container.querySelectorAll("a")).some((a) => a.getAttribute("href")?.includes("a".repeat(16)))).toBe(false);
  });
});

describe("items page: analysed images", () => {
  it("loads an item's images on demand", async () => {
    const user = userEvent.setup();
    const plain: RegionalItem = { ...item, id: "item-2", title: "Text-only report", media_count: 0, has_media: false };
    const itemDetail: RegionalItemDetail = { ...item, media: [defacement, passport, bomb] };
    const { wrap, fetchImpl } = setup(viewer, {
      "GET /regional/items": { items: [item, plain], next_cursor: null },
      "GET /regional/items/item-1": itemDetail,
    });
    wrap(<RegionalItemsPage />);
    expect(await screen.findByText(item.title)).toBeInTheDocument();
    const [row, other] = screen.getAllByRole("row").slice(1);
    expect(within(other!).queryByRole("button", { name: /Images/ })).not.toBeInTheDocument();
    expect(callsTo(fetchImpl, "GET", "/regional/items/item-1")).toHaveLength(0);
    await user.click(within(row!).getByRole("button", { name: "Images (3)" }));
    const list = await within(row!).findByRole("list", { name: `Images of ${item.title}` });
    expect(within(list).getAllByRole("listitem")).toHaveLength(3);
    expect(within(list).getByText("personal data")).toBeInTheDocument();
    await user.click(within(row!).getByRole("button", { name: "Hide images" }));
    expect(within(row!).queryByRole("list", { name: `Images of ${item.title}` })).not.toBeInTheDocument();
  });
});

describe("settings: image analysis switches", () => {
  it("is off by default, asks before each switch and keeps unsaved settings edits", async () => {
    const user = userEvent.setup();
    const { wrap, fetchImpl } = setup(admin, {
      "GET /regional/settings": settings,
      "PUT /regional/settings/media": (body: RegionalSettings["media"]) => ({ ...settings, media: body }),
    });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("Image analysis");
    expect(within(card).getByText("off")).toBeInTheDocument();
    expect(within(card).getByRole("switch", { name: "Analyse attached images" })).toHaveAttribute("aria-checked", "false");
    expect(within(card).getByRole("switch", { name: "Describe images with the vision model" })).toHaveAttribute("aria-checked", "false");
    const time = screen.getByLabelText("Digest time");
    await user.clear(time);
    await user.type(time, "10:30");

    // cancelling the confirmation sends nothing
    await user.click(within(card).getByRole("switch", { name: "Analyse attached images" }));
    let dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(callsTo(fetchImpl, "PUT", "/regional/settings/media")).toHaveLength(0);

    await user.click(within(card).getByRole("switch", { name: "Analyse attached images" }));
    dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent(/deleted within 7 days/);
    await user.click(within(dialog).getByRole("button", { name: "Turn on" }));
    await waitFor(() => expect(callsTo(fetchImpl, "PUT", "/regional/settings/media")).toEqual([{ enabled: true, vision_enabled: false }]));
    expect(await within(card).findByText("on")).toBeInTheDocument();

    await user.click(within(card).getByRole("switch", { name: "Describe images with the vision model" }));
    dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Use the vision model" }));
    await waitFor(() => expect(callsTo(fetchImpl, "PUT", "/regional/settings/media")).toHaveLength(2));
    expect(callsTo(fetchImpl, "PUT", "/regional/settings/media")[1]).toEqual({ enabled: true, vision_enabled: true });
    // the LLM is off in these settings: the vision step stays idle and the card says so
    expect(await within(card).findByRole("note")).toHaveTextContent("only while image analysis and the LLM are both on");
    expect(screen.getByLabelText("Digest time")).toHaveValue("10:30");
    expect(callsTo(fetchImpl, "PUT", "/regional/settings")).toHaveLength(0);
  });

  it("turns image analysis off without a confirmation", async () => {
    const user = userEvent.setup();
    const on = { ...settings, media: { enabled: true, vision_enabled: false } };
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/settings": on, "PUT /regional/settings/media": settings });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("Image analysis");
    await user.click(within(card).getByRole("switch", { name: "Analyse attached images" }));
    await waitFor(() => expect(callsTo(fetchImpl, "PUT", "/regional/settings/media")).toEqual([{ enabled: false, vision_enabled: false }]));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(await within(card).findByText("off")).toBeInTheDocument();
  });
});
