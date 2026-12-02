import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import type { Me, Permission } from "@/lib/permissions";
import { botTokenError, chatIdError, decisionLabel, scheduledMessage, summaryError } from "@/lib/regional";
import type { Channel, Page, RegionalPublication, RegionalReviewItem, RegionalSettings } from "@/lib/types";
import ChannelsPage from "../channels/page";
import RegionalPublicationsPage from "./publications/page";
import RegionalReviewPage from "./review/page";
import RegionalSettingsPage from "./settings/page";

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
const analyst = me("analyst", [...READ, "regional:review"]);
const admin = me("admin", [...READ, "regional:review", "regional:configure", "channels:read", "channels:write"]);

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
const reviewItem: RegionalReviewItem = {
  id: "inc-1",
  title: "Example channel reports an attack on a bank",
  category: "ransomware",
  severity: "high",
  countries: ["UZ"],
  sectors: ["banking"],
  actors: [],
  cves: [],
  is_claim: false,
  global_critical: false,
  confidence: 0.75,
  source_count: 1,
  independent_source_count: 1,
  review_status: "unreviewed",
  victim_disclosure: "sector_only",
  summary_uz: "Bankka hujum qayd etildi.",
  summary_source: "template",
  first_seen_at: "2026-12-02T08:00:00+00:00",
  last_seen_at: "2026-12-02T08:00:00+00:00",
  telegram: true,
  publish_decision: "review",
  publish_review: null,
  pending_kind: "post",
  claimed_victim: "[ORG] Example Bank",
  victim_may_be_named: false,
  preview: "🟠 Yuqori: to'lov talab qiluvchi dastur (ransomware) hujumi\n🌍 O'zbekiston\n\n#UZ #ransomware",
};
const page = <T,>(items: T[]): Page<T> => ({ items, next_cursor: null });
const publication: RegionalPublication = {
  id: "p1",
  incident_id: "inc-1",
  channel_id: "c1",
  channel_name: "Feed",
  kind: "post",
  status: "retrying",
  decision: "auto_labeled",
  attempts: 2,
  next_attempt_at: "2026-12-02T10:00:00+00:00",
  sent_at: null,
  telegram_message_id: null,
  reply_to_message_id: null,
  last_error: "TelegramApiError: Telegram sendMessage failed (429): Too Many Requests",
  digest_date: null,
  incident_count: 1,
  created_at: "2026-12-02T09:00:00+00:00",
};

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function setup(user: Me, routes: Record<string, unknown>) {
  const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = (String(url).split("?")[0] ?? "").replace("/api/v1", "");
    const key = `${init?.method ?? "GET"} ${path}`;
    return key in routes ? jsonRes(routes[key]) : jsonRes({ error: { code: "not_found", message: key } }, 404);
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

describe("publishing helpers", () => {
  it("validates chat ids, bot tokens and summaries", () => {
    expect(chatIdError("@example_channel")).toBeNull();
    expect(chatIdError("-1001234567890")).toBeNull();
    expect(chatIdError("example")).not.toBeNull();
    expect(chatIdError("@ab")).not.toBeNull();
    expect(botTokenError("123456789:AAbbCCddEEffGGhhIIjjKKllMMnn")).toBeNull();
    expect(botTokenError("not-a-token")).not.toBeNull();
    expect(summaryError("short")).not.toBeNull();
    expect(summaryError("Bankka hujum qayd etildi.")).toBeNull();
    expect(summaryError("x".repeat(1201))).not.toBeNull();
    expect(decisionLabel("auto_labeled")).toMatch(/unverified/);
    expect(scheduledMessage("held")).toMatch(/publishing is off/);
    expect(scheduledMessage("none")).toMatch(/will not be sent/);
  });
});

describe("publication review page", () => {
  it("is not available without regional:review", () => {
    const { wrap, fetchImpl } = setup(viewer, {});
    wrap(<RegionalReviewPage />);
    expect(screen.getByText(/not permitted/i)).toBeInTheDocument();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("shows the preview and approves with sector-only disclosure when naming is not allowed", async () => {
    const user = userEvent.setup();
    const { wrap, fetchImpl } = setup(analyst, {
      "GET /regional/review": page([reviewItem]),
      "GET /regional/settings": settings,
      "POST /regional/incidents/inc-1/publish": {
        incident_id: "inc-1", publish_decision: "review", publish_review: "approved", victim_disclosure: "sector_only",
        summary_uz: reviewItem.summary_uz, summary_source: "template", publishing_enabled: false, scheduled: "held",
      },
    });
    wrap(<RegionalReviewPage />);
    const queue = await screen.findByRole("list", { name: "Review queue" });
    expect(within(queue).getByLabelText("Post preview")).toHaveTextContent("#UZ #ransomware");
    expect(screen.getByRole("note")).toHaveTextContent(/Publishing is off/);
    await user.click(within(queue).getByRole("button", { name: "Approve" }));
    const dialog = await screen.findByRole("dialog");
    const select = within(dialog).getByLabelText("Victim in the post");
    expect(within(select).getByRole("option", { name: "Name the organization" })).toBeDisabled();
    await user.type(within(dialog).getByLabelText("Note (optional)"), "Checked");
    await user.click(within(dialog).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(callsTo(fetchImpl, "POST", "/regional/incidents/inc-1/publish")).toHaveLength(1));
    expect(callsTo(fetchImpl, "POST", "/regional/incidents/inc-1/publish")[0]).toEqual({ note: "Checked", victim_disclosure: "sector_only" });
    expect(await screen.findByText(/Approved\. Nothing is sent while publishing is off/)).toBeInTheDocument();
  });

  it("rejects and edits the summary", async () => {
    const user = userEvent.setup();
    const result = { incident_id: "inc-1", publish_decision: "review", publish_review: "rejected", victim_disclosure: "sector_only", summary_uz: "x", summary_source: "analyst", publishing_enabled: true, scheduled: "none" };
    const { wrap, fetchImpl } = setup(analyst, {
      "GET /regional/review": page([reviewItem]),
      "GET /regional/settings": { ...settings, publishing: { enabled: true, enabled_at: "2026-12-02T09:00:00+00:00", auto_llm_summary: false } },
      "POST /regional/incidents/inc-1/reject": result,
      "POST /regional/incidents/inc-1/edit-summary": result,
    });
    wrap(<RegionalReviewPage />);
    await user.click(await screen.findByRole("button", { name: "Reject" }));
    let dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(callsTo(fetchImpl, "POST", "/regional/incidents/inc-1/reject")).toEqual([{}]));

    await user.click(await screen.findByRole("button", { name: "Edit summary" }));
    dialog = await screen.findByRole("dialog");
    const box = within(dialog).getByLabelText(/Summary/);
    await user.clear(box);
    await user.type(box, "short");
    expect(within(dialog).getByRole("button", { name: "Save summary" })).toBeDisabled();
    await user.type(box, " text for the channel");
    await user.click(within(dialog).getByRole("button", { name: "Save summary" }));
    await waitFor(() => expect(callsTo(fetchImpl, "POST", "/regional/incidents/inc-1/edit-summary")).toEqual([{ summary_uz: "short text for the channel" }]));
  });
});

describe("publications page", () => {
  it("lists the log with retries and sanitized errors", async () => {
    const { wrap } = setup(viewer, {
      "GET /regional/publications": page([publication, { ...publication, id: "p2", kind: "digest", status: "sent", incident_id: null, incident_count: 4, digest_date: "2026-12-02", last_error: null, telegram_message_id: 77 }]),
    });
    wrap(<RegionalPublicationsPage />);
    expect(await screen.findByText(/Too Many Requests/)).toBeInTheDocument();
    expect(screen.getByText("4 incidents")).toBeInTheDocument();
    expect(screen.getByText("77")).toBeInTheDocument();
    expect(screen.getByText(/labelled unverified/)).toBeInTheDocument();
  });

  it("tells an empty log apart from filters that match nothing", async () => {
    const { wrap } = setup(viewer, { "GET /regional/publications": page([]) });
    wrap(<RegionalPublicationsPage />);
    expect(await screen.findByText("Nothing published yet")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Status"), "dead");
    expect(await screen.findByText("No publications match")).toBeInTheDocument();
  });
});

describe("settings publishing switch", () => {
  it("is off by default and turns on after confirmation", async () => {
    const user = userEvent.setup();
    const on = { ...settings, publishing: { enabled: true, enabled_at: "2026-12-02T10:00:00+00:00", auto_llm_summary: false } };
    const { wrap, fetchImpl } = setup(admin, {
      "GET /regional/settings": settings,
      "PUT /regional/settings/publishing": on,
    });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("Publishing");
    expect(within(card).getByText("off")).toBeInTheDocument();
    await user.click(within(card).getByRole("button", { name: "Turn publishing on" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Turn on" }));
    await waitFor(() => expect(callsTo(fetchImpl, "PUT", "/regional/settings/publishing")).toEqual([{ enabled: true }]));
    expect(await within(card).findByText("on")).toBeInTheDocument();
  });

  it("allows LLM summaries in automatic posts only after confirmation, and keeps unsaved settings edits", async () => {
    const user = userEvent.setup();
    const llmOn = { ...settings, publishing: { ...settings.publishing, auto_llm_summary: true } };
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/settings": settings, "PUT /regional/settings/publishing": llmOn });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("Publishing");
    const time = screen.getByLabelText("Digest time");
    await user.clear(time);
    await user.type(time, "10:30");
    const box = within(card).getByRole("checkbox", { name: /Use LLM summaries in automatic posts \(off: template summary until an analyst approves\)/ });
    expect(box).not.toBeChecked();
    await user.click(box);
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Use LLM summaries" }));
    await waitFor(() => expect(callsTo(fetchImpl, "PUT", "/regional/settings/publishing")).toEqual([{ enabled: false, auto_llm_summary: true }]));
    await waitFor(() => expect(box).toBeChecked());
    expect(screen.getByLabelText("Digest time")).toHaveValue("10:30"); // the form below was not reset
  });

  it("is not shown without regional:configure", () => {
    const { wrap } = setup(analyst, { "GET /regional/settings": settings });
    wrap(<RegionalSettingsPage />);
    expect(screen.queryByRole("checkbox", { name: /Use LLM summaries/ })).not.toBeInTheDocument();
    expect(screen.getByText(/not permitted/i)).toBeInTheDocument();
  });
});

describe("channels page: telegram", () => {
  it("creates a telegram channel with a chat id, the regional feed flag and a bot token", async () => {
    const user = userEvent.setup();
    const created: Channel = {
      id: "c9", type: "telegram", name: "Feed", enabled: false, min_severity: "high", config: { chat_id: "@example_channel", regional_feed: true },
      has_secret: true, secret_fingerprint: "abcd1234", created_at: "2026-12-02T09:00:00+00:00", updated_at: "2026-12-02T09:00:00+00:00",
    };
    const { wrap, fetchImpl } = setup(admin, { "GET /channels": [], "POST /channels": created });
    wrap(<ChannelsPage />);
    await user.click(await screen.findByRole("button", { name: /new channel/i }));
    const dialog = await screen.findByRole("dialog");
    await user.selectOptions(within(dialog).getByLabelText("Type"), "telegram");
    await user.type(within(dialog).getByLabelText("Name"), "Feed");
    const save = within(dialog).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Channel \(@username/), "@example_channel");
    await user.click(within(dialog).getByRole("switch", { name: "Regional feed channel" }));
    await user.type(within(dialog).getByLabelText("Bot token"), "123456789:AAbbCCddEEffGGhhIIjjKKllMMnn");
    await user.click(save);
    await waitFor(() => expect(callsTo(fetchImpl, "POST", "/channels")).toHaveLength(1));
    const body = callsTo(fetchImpl, "POST", "/channels")[0];
    expect(body).toMatchObject({ type: "telegram", name: "Feed", config: { chat_id: "@example_channel", regional_feed: true }, secret: "123456789:AAbbCCddEEffGGhhIIjjKKllMMnn" });
  });
});
