// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createMockServer, mockState } from "./server.mjs";

let server;
let base;
const me = () => fetch(`${base}/api/auth/me`).then((r) => r.json());
const post = (path, body, token) =>
  fetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json", ...(token ? { "x-csrf-token": token } : {}) }, body: JSON.stringify(body) });

beforeAll(async () => {
  server = createMockServer({ role: "analyst" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
afterAll(() => new Promise((r) => server.close(r)));

describe("mock API", () => {
  it("derives /me permissions from the role", async () => {
    const m = await me();
    expect(m.roles).toEqual(["analyst"]);
    expect(m.permissions).toContain("alerts:write");
    expect(m.permissions).not.toContain("channels:write");
    expect(m.csrf_token).toBeTruthy();
  });

  it("rejects unsafe requests without the CSRF token and forbids missing permissions", async () => {
    const { csrf_token } = await me();
    const noToken = await post("/api/v1/channels", { type: "email", name: "x", config: { recipients: ["a@example.com"] } });
    expect(noToken.status).toBe(403);
    expect((await noToken.json()).error.code).toBe("csrf_failed");
    const forbidden = await post("/api/v1/channels", { type: "email", name: "x", config: { recipients: ["a@example.com"] } }, csrf_token);
    expect(forbidden.status).toBe(403);
    expect((await forbidden.json()).error.code).toBe("forbidden");
  });

  it("paginates with opaque cursors and repeatable status filters", async () => {
    const p1 = await fetch(`${base}/api/v1/alerts?limit=5&status=new&status=acknowledged`).then((r) => r.json());
    expect(p1.items).toHaveLength(5);
    expect(p1.items.every((a) => ["new", "acknowledged"].includes(a.status))).toBe(true);
    const p2 = await fetch(`${base}/api/v1/alerts?limit=5&status=new&status=acknowledged&cursor=${p1.next_cursor}`).then((r) => r.json());
    expect(p2.items[0].id).not.toBe(p1.items[0].id);
    const bad = await fetch(`${base}/api/v1/alerts?cursor=%%%`);
    expect(bad.status).toBe(422);
  });

  it("returns 409 with current_version on a stale rule update", async () => {
    const { csrf_token } = await me();
    const [rule] = await fetch(`${base}/api/v1/rules`).then((r) => r.json());
    const { id, created_at: _c, updated_at: _u, ...body } = rule;
    const res = await fetch(`${base}/api/v1/rules/${id}`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": csrf_token }, body: JSON.stringify({ ...body, version: rule.version - 1 || 99 }) });
    expect(res.status).toBe(409);
    expect((await res.json()).error.details).toEqual({ current_version: rule.version });
  });

  it("lets feed.failed rules name any source key, regional ones included (RG-02e)", async () => {
    const schema = await fetch(`${base}/api/v1/rules/schema`).then((r) => r.json());
    expect(schema.fields["feed.failed"]).toContainEqual({ name: "feed.source_key", type: "string", label: "Feed source key" });
    const { csrf_token } = await me();
    const conditions = { all: [{ field: "feed.source_key", op: "starts_with", value: "uz_" }, { field: "feed.consecutive_failures", op: "gte", value: 2 }] };
    const res = await post("/api/v1/rules", { name: "Regional sources failing", event_type: "feed.failed", conditions }, csrf_token);
    expect(res.status).toBe(201);
    expect((await res.json()).conditions).toEqual(conditions);
  });

  it("masks emails for viewers and enforces use_reset on the exposure workflow", async () => {
    mockState.role = "viewer";
    const page = await fetch(`${base}/api/v1/exposures?limit=3`).then((r) => r.json());
    expect(page.items.every((e) => e.email === e.email_masked && e.email.includes("***"))).toBe(true);
    mockState.role = "analyst";
    const { csrf_token } = await me();
    const triaged = (await fetch(`${base}/api/v1/exposures?status=triaged&limit=1`).then((r) => r.json())).items[0];
    const res = await post(`/api/v1/exposures/${triaged.id}/transition`, { to: "reset_requested" }, csrf_token);
    expect(res.status).toBe(409);
    expect((await res.json()).error.code).toBe("use_reset");
  });

  it("serves the regional registry with legal_ref and connector gates", async () => {
    mockState.role = "viewer";
    const candidates = await fetch(`${base}/api/v1/regional/candidates?status=proposed`).then((r) => r.json());
    expect(candidates.length).toBeGreaterThan(0);
    expect(candidates.every((c) => c.connector !== "onion" && !/@/.test(c.url))).toBe(true);
    let { csrf_token } = await me();
    expect((await post(`/api/v1/regional/candidates/${candidates[0].id}/approve`, { legal_ref: "LIA-1" }, csrf_token)).status).toBe(403);

    mockState.role = "admin";
    ({ csrf_token } = await me());
    const missing = await post(`/api/v1/regional/candidates/${candidates[0].id}/approve`, {}, csrf_token);
    expect(missing.status).toBe(422);
    const ok = await post(`/api/v1/regional/candidates/${candidates[0].id}/approve`, { legal_ref: "LIA-REG-01" }, csrf_token);
    expect((await ok.json()).status).toBe("approved");
    const enable = await post(`/api/v1/regional/sources/${candidates[0].key}/enable`, undefined, csrf_token);
    expect(enable.status).toBe(409);
    expect((await enable.json()).error.code).toBe("connector_unavailable");

    // stage 6: onion sources need the onion_site type, keep the policy locked to never and warn about ransomware.live
    const onion = {
      key: "example_onion", name: "Example leak site", connector: "onion", reliability: "D", source_type: "onion_site",
      legal_ref: "LEGAL-ONION-01", country_focus: ["UZ"], config: { base_url: `http://${"a".repeat(56)}.onion`, list_paths: ["/"] },
    };
    expect((await post("/api/v1/regional/sources", { ...onion, publication_policy: "auto" }, csrf_token)).status).toBe(409);
    expect((await post("/api/v1/regional/sources", { ...onion, source_type: "news" }, csrf_token)).status).toBe(422);
    const created = await post("/api/v1/regional/sources", onion, csrf_token).then((r) => r.json());
    expect(created.profile.publication_policy).toBe("never");
    expect(created.connector_available).toBe(true);
    const incomplete = await post("/api/v1/regional/sources/example_onion/enable", undefined, csrf_token);
    expect((await incomplete.json()).error.code).toBe("config_incomplete");
    const profile = { ...onion.config, group: "ExampleLocker", item_selector: "article", victim_selector: "h2" };
    await fetch(`${base}/api/v1/regional/sources/example_onion`, { method: "PATCH", headers: { "content-type": "application/json", "x-csrf-token": csrf_token }, body: JSON.stringify({ config: profile }) });
    const enabled = await post("/api/v1/regional/sources/example_onion/enable", undefined, csrf_token).then((r) => r.json());
    expect(enabled.enabled).toBe(true);
    expect(enabled.warnings[0]).toContain("example_leaksite_monitor");

    const settings = await fetch(`${base}/api/v1/regional/settings`).then((r) => r.json());
    // publishing and image analysis have their own endpoints: the full PUT refuses them
    const { updated_by: _u, updated_at: _t, publishing: _pub, media: _media, ...body } = settings;
    expect((await fetch(`${base}/api/v1/regional/settings`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": csrf_token }, body: JSON.stringify(settings) })).status).toBe(422);
    const put = (b) => fetch(`${base}/api/v1/regional/settings`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": csrf_token }, body: JSON.stringify(b) });
    const llm = { enabled: true, telegram_content_allowed: true, daily_budget_usd: 1 };
    const refused = await put({ ...body, llm });
    expect((await refused.json()).error.code).toBe("legal_ref_required");
    const allowed = await put({ ...body, llm, legal_ref: "LEGAL-TG-01" }).then((r) => r.json());
    expect(allowed.llm.telegram_legal_ref).toBe("LEGAL-TG-01");
    mockState.role = "analyst";
  });

  it("serves the regional overview counts and switches to regional:read only (Stage 7)", async () => {
    const o = await fetch(`${base}/api/v1/regional/overview`).then((r) => r.json());
    expect(o.windows.map((w) => w.days)).toEqual([7, 30]);
    const [week, month] = o.windows;
    expect(Object.keys(week.by_country)).toEqual(["UZ", "KZ", "KG", "TJ", "TM"]);
    expect(Object.keys(week.by_severity)).toEqual(["info", "low", "medium", "high", "critical"]);
    expect(month.total).toBeGreaterThanOrEqual(week.total);
    const settings = await fetch(`${base}/api/v1/regional/settings`).then((r) => r.json());
    expect(o.pipeline).toMatchObject({ llm_enabled: settings.llm.enabled, media_enabled: settings.media.enabled, publishing_enabled: settings.publishing.enabled });
    const sources = await fetch(`${base}/api/v1/regional/sources`).then((r) => r.json());
    const enabled = (connectors) => sources.filter((x) => x.enabled && connectors.includes(x.connector)).length;
    expect(o.pipeline.telegram_sources_enabled).toBe(enabled(["telegram_web", "telegram_mtproto"]));
    expect(o.pipeline.onion_sources_enabled).toBe(enabled(["onion"]));
    mockState.role = "service_reader";
    expect((await fetch(`${base}/api/v1/regional/overview`)).status).toBe(403);
    mockState.role = "analyst";
  });

  describe("regional incidents (Stage 2)", () => {
    const list = (qs = "") => fetch(`${base}/api/v1/regional/incidents${qs}`);
    const items = async (qs = "") => (await list(qs).then((r) => r.json())).items;
    const as = async (role) => {
      mockState.role = role;
      return (await me()).csrf_token;
    };
    afterAll(() => {
      mockState.role = "analyst";
    });

    it("hides irrelevant incidents by default and applies every filter", async () => {
      await as("viewer");
      const all = await items();
      expect(all.length).toBeGreaterThanOrEqual(6);
      expect(all.some((i) => i.review_status === "irrelevant")).toBe(false);
      expect(all.map((i) => i.last_seen_at)).toEqual([...all.map((i) => i.last_seen_at)].sort().reverse());
      expect(all[0]).not.toHaveProperty("iocs");
      expect((await items("?review_status=irrelevant")).every((i) => i.review_status === "irrelevant")).toBe(true);
      expect((await items("?review_status=irrelevant")).length).toBeGreaterThan(0);
      const kz = await items("?country=KZ");
      expect(kz.length).toBeGreaterThan(0);
      expect(kz.every((i) => i.countries.includes("KZ"))).toBe(true);
      const global = await items("?global_critical=true");
      expect(global.length).toBeGreaterThan(0);
      expect(global.every((i) => i.global_critical && i.countries.length === 0 && i.cves.length > 0)).toBe(true);
      expect((await items("?global_critical=false")).every((i) => !i.global_critical)).toBe(true);
      expect((await items("?category=ransomware&severity=critical")).every((i) => i.category === "ransomware" && i.severity === "critical")).toBe(true);
      expect((await items("?q=TELECOM")).map((i) => i.title)).toEqual(["Initial access to a telecom operator offered on a forum"]);
      const leak = await items("?source=example_leaksite_monitor");
      expect(leak.length).toBeGreaterThan(0);
      expect(leak.every((i) => i.is_claim)).toBe(true);
      const page = await list("?limit=2").then((r) => r.json());
      expect(page.items).toHaveLength(2);
      expect(page.next_cursor).toBeTruthy();
      for (const bad of ["?country=RU", "?category=spam", "?severity=urgent", "?review_status=done", "?global_critical=maybe", "?source=Bad-Key", "?since=yesterday", `?q=${"x".repeat(201)}`]) {
        expect((await list(bad)).status).toBe(422);
      }
    });

    it("shows the masked claimed victim only to reviewers unless the victim was named", async () => {
      await as("viewer");
      const [claim] = await items("?q=logistics");
      const named = (await items("?q=municipal"))[0];
      const asViewer = await fetch(`${base}/api/v1/regional/incidents/${claim.id}`).then((r) => r.json());
      expect(asViewer.victim_disclosure).toBe("sector_only");
      expect(asViewer.claimed_victim).toBeNull();
      expect((await fetch(`${base}/api/v1/regional/incidents/${named.id}`).then((r) => r.json())).claimed_victim).toBe("Example Municipal Portal");
      await as("analyst");
      const asAnalyst = await fetch(`${base}/api/v1/regional/incidents/${claim.id}`).then((r) => r.json());
      expect(asAnalyst.claimed_victim).toBe("[ORG] Example Logistics");
      expect(asAnalyst.items.length).toBeGreaterThan(0);
      expect(asAnalyst.sources.map((s) => s.key)).toEqual(["example_leaksite_monitor"]);
      const [kev] = await items("?global_critical=true");
      const kevDetail = await fetch(`${base}/api/v1/regional/incidents/${kev.id}`).then((r) => r.json());
      expect(kevDetail.cve_links).toEqual([{ cve_id: "CVE-2025-0282", known: true, kev: true }]);
      expect(kevDetail.confidence_breakdown[0]).toEqual({ family: "cisa_kev", source_key: "cisa_kev", reliability: "A", p: 0.9 });
      expect((await fetch(`${base}/api/v1/regional/incidents/00000000-0000-4000-a000-000000000000`)).status).toBe(404);
    });

    it("reviews incidents with regional:review only and validates the body", async () => {
      const [ddos] = await items("?q=DDoS");
      const path = `/api/v1/regional/incidents/${ddos.id}/review`;
      let token = await as("viewer");
      expect((await post(path, { action: "relevant" }, token)).status).toBe(403);
      token = await as("analyst");
      expect((await post(path, { action: "delete" }, token)).status).toBe(422);
      expect((await post(path, { action: "relevant", extra: 1 }, token)).status).toBe(422);
      expect((await post(path, { action: "relevant", note: "n".repeat(501) }, token)).status).toBe(422);
      const relevant = await post(path, { action: "relevant", note: " confirmed by a second outlet " }, token).then((r) => r.json());
      expect(relevant).toMatchObject({ review_status: "relevant", review_note: "confirmed by a second outlet" });
      expect(relevant.reviewed_at).toBeTruthy();
      expect(relevant.items.every((i) => i.status !== "needs_review")).toBe(true);
      const irrelevant = await post(path, { action: "irrelevant" }, token).then((r) => r.json());
      expect(irrelevant.review_note).toBeNull();
      expect(irrelevant.items.every((i) => i.status === "rejected")).toBe(true);
      expect((await items()).some((i) => i.id === ddos.id)).toBe(false);
      expect((await items("?review_status=irrelevant")).some((i) => i.id === ddos.id)).toBe(true);
    });

    it("serves the Telegram status, badges and source rules (Stage 4)", async () => {
      await as("analyst");
      expect((await fetch(`${base}/api/v1/regional/telegram/status`)).status).toBe(403);
      await as("admin");
      const status = await fetch(`${base}/api/v1/regional/telegram/status`).then((r) => r.json());
      expect(status).toMatchObject({ session_present: false, web_sources_enabled: 1, mtproto_sources_enabled: 0, login_command: "make telegram-login" });
      const incidents = (await list("?limit=100").then((r) => r.json())).items;
      const tg = incidents.find((i) => i.telegram);
      expect(tg).toBeDefined();
      const detail = await fetch(`${base}/api/v1/regional/incidents/${tg.id}`).then((r) => r.json());
      const item = detail.items.find((it) => it.connector === "telegram_web");
      expect(item.canonical_url).toMatch(/^https:\/\/t\.me\/example_channel\/\d+$/);
      const { csrf_token } = await me();
      const create = (body) => post("/api/v1/regional/sources", { name: "Example", reliability: "E", legal_ref: "LIA-REG-07", country_focus: ["UZ"], source_type: "telegram_channel", ...body }, csrf_token);
      expect((await create({ key: "example_tg_bad", connector: "telegram_web", config: { username: "bad-name" } })).status).toBe(422);
      const web = await create({ key: "example_tg_web", connector: "telegram_web", config: { username: "example_channel_two" } }).then((r) => r.json());
      expect(web.profile.publication_policy).toBe("review");
      const invite = await create({ key: "example_tg_private", connector: "telegram_mtproto", config: { invite_link: "https://t.me/+AbCdEfGh1234" } });
      expect(invite.status).toBe(422);
      const mt = await create({ key: "example_tg_mt", connector: "telegram_mtproto", config: { username: "example_channel_three" } });
      expect(mt.status).toBe(201);
      const enable = await post("/api/v1/regional/sources/example_tg_mt/enable", undefined, csrf_token);
      expect(enable.status).toBe(409);
      expect((await enable.json()).error.code).toBe("telegram_not_logged_in");
    });

    it("serves the LLM status to regional:configure only", async () => {
      await as("analyst");
      expect((await fetch(`${base}/api/v1/regional/llm/status`)).status).toBe(403);
      await as("admin");
      const status = await fetch(`${base}/api/v1/regional/llm/status`).then((r) => r.json());
      expect(status).toMatchObject({ provider: "ollama", configured: true, reachable: true, model_present: true, error: null });
      expect(status.today).toEqual(expect.objectContaining({ calls: expect.any(Number), cache_hits: expect.any(Number) }));
      expect(status.cap_reached).toBe(status.today.calls >= status.max_daily_calls);
    });

    it("serves the publication review queue, decisions, log and switch (Stage 3)", async () => {
      let token = await as("viewer");
      expect((await fetch(`${base}/api/v1/regional/review`)).status).toBe(403);
      const log = await fetch(`${base}/api/v1/regional/publications?kind=digest`).then((r) => r.json());
      expect(log.items.length).toBeGreaterThan(0);
      expect(log.items.every((p) => p.kind === "digest" && p.incident_id === null)).toBe(true);
      expect((await fetch(`${base}/api/v1/regional/publications?status=bogus`)).status).toBe(422);

      token = await as("analyst");
      const queue = await fetch(`${base}/api/v1/regional/review?limit=100`).then((r) => r.json());
      expect(queue.items.length).toBeGreaterThan(0);
      expect(queue.items.every((i) => i.publish_decision === "review" && typeof i.preview === "string")).toBe(true);
      const tg = queue.items.find((i) => i.telegram);
      expect(tg).toBeDefined();
      const path = (id, action) => `/api/v1/regional/incidents/${id}/${action}`;
      expect((await post(path(tg.id, "publish"), { victim_disclosure: "everyone" }, token)).status).toBe(422);
      const approved = await post(path(tg.id, "publish"), { note: "checked" }, token).then((r) => r.json());
      expect(approved).toMatchObject({ publish_review: "approved", publishing_enabled: false, scheduled: "held" });
      const after = await fetch(`${base}/api/v1/regional/review?limit=100`).then((r) => r.json());
      expect(after.items.some((i) => i.id === tg.id)).toBe(false);
      expect((await post(path(tg.id, "edit-summary"), { summary_uz: "short" }, token)).status).toBe(422);
      const edited = await post(path(tg.id, "edit-summary"), { summary_uz: "Tahlilchi matni: aloqa soc@example.com orqali." }, token).then((r) => r.json());
      expect(edited.summary_source).toBe("analyst");
      expect(edited.summary_uz).not.toContain("soc@example.com");

      const incidents = (await fetch(`${base}/api/v1/regional/incidents?limit=100`).then((r) => r.json())).items;
      // reported only by the ransomware.live monitor: never published
      const claim = incidents.find((i) => i.title.startsWith("Ransomware group claims"));
      const never = await post(path(claim.id, "publish"), {}, token);
      expect(never.status).toBe(409);
      expect((await never.json()).error.code).toBe("publication_never");
      expect(queue.items.some((i) => i.id === claim.id)).toBe(false);
      const rejected = await post(path(claim.id, "reject"), {}, token).then((r) => r.json());
      expect(rejected).toMatchObject({ publish_review: "rejected", scheduled: "none" });

      expect((await fetch(`${base}/api/v1/regional/settings/publishing`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": token }, body: JSON.stringify({ enabled: true }) })).status).toBe(403);
      token = await as("admin");
      const switchTo = (b) => fetch(`${base}/api/v1/regional/settings/publishing`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": token }, body: JSON.stringify(b) });
      expect((await switchTo({ enabled: "yes" })).status).toBe(422);
      const on = await switchTo({ enabled: true }).then((r) => r.json());
      expect(on.publishing.enabled).toBe(true);
      expect(on.publishing.enabled_at).toBeTruthy();
      const off = await switchTo({ enabled: false }).then((r) => r.json());
      expect(off.publishing).toEqual({ enabled: false, enabled_at: on.publishing.enabled_at, auto_llm_summary: false });
      expect((await switchTo({ enabled: false, auto_llm_summary: "yes" })).status).toBe(422);
      const llm = await switchTo({ enabled: false, auto_llm_summary: true }).then((r) => r.json());
      expect(llm.publishing).toEqual({ enabled: false, enabled_at: on.publishing.enabled_at, auto_llm_summary: true });
      const kept = await switchTo({ enabled: false }).then((r) => r.json());
      expect(kept.publishing.auto_llm_summary).toBe(true);
      await switchTo({ enabled: false, auto_llm_summary: false });

      const channel = (b) => post("/api/v1/channels", { type: "telegram", name: "Example feed", enabled: false, min_severity: "high", ...b }, token);
      expect((await channel({ config: { chat_id: "example", regional_feed: true }, secret: "123456789:AAbbCCddEEffGGhhIIjjKKllMMnn" })).status).toBe(422);
      expect((await channel({ config: { chat_id: "@example_feed", regional_feed: true }, secret: "not-a-token" })).status).toBe(422);
      expect((await channel({ config: { chat_id: "@example_feed", regional_feed: true } })).status).toBe(422);
      const created = await channel({ config: { chat_id: "@example_feed", regional_feed: true }, secret: "123456789:AAbbCCddEEffGGhhIIjjKKllMMnn" });
      expect(created.status).toBe(201);
      const body = await created.json();
      expect(body).toMatchObject({ type: "telegram", has_secret: true, config: { chat_id: "@example_feed", regional_feed: true } });
      expect(JSON.stringify(body)).not.toContain("AAbbCCdd");
    });

    it("serves analysed images without the image and switches image analysis (Stage 5)", async () => {
      await as("viewer");
      const all = (await fetch(`${base}/api/v1/regional/items?limit=100`).then((r) => r.json())).items;
      const withMedia = all.filter((i) => i.media_count > 0);
      expect(withMedia.length).toBeGreaterThan(0);
      expect(all.every((i) => !("media" in i))).toBe(true);
      const tg = withMedia.find((i) => i.connector === "telegram_web");
      const detail = await fetch(`${base}/api/v1/regional/items/${tg.id}`).then((r) => r.json());
      expect(detail.media).toHaveLength(tg.media_count);
      const personal = detail.media.find((m) => m.contains_personal_data);
      expect(personal.ocr_text).toBeNull(); // personal-data OCR text: reviewers only
      expect(JSON.stringify(detail.media)).not.toMatch(/https?:|\/data\/media|stored_path/);
      expect((await fetch(`${base}/api/v1/regional/items/00000000-0000-4000-a000-000000000000`)).status).toBe(404);
      await as("analyst");
      const incident = await fetch(`${base}/api/v1/regional/incidents/${tg.incident_id}`).then((r) => r.json());
      const report = incident.items.find((it) => it.id === tg.id);
      expect(report.media.find((m) => m.contains_personal_data).ocr_text).toContain("[PASSPORT]");

      let token = await as("analyst");
      const switchTo = (b) => fetch(`${base}/api/v1/regional/settings/media`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": token }, body: JSON.stringify(b) });
      expect((await switchTo({ enabled: true, vision_enabled: false })).status).toBe(403);
      token = await as("admin");
      expect((await fetch(`${base}/api/v1/regional/settings`).then((r) => r.json())).media).toEqual({ enabled: false, vision_enabled: false });
      expect((await switchTo({ enabled: true })).status).toBe(422);
      expect((await switchTo({ enabled: true, vision_enabled: false, extra: 1 })).status).toBe(422);
      const on = await switchTo({ enabled: true, vision_enabled: true }).then((r) => r.json());
      expect(on.media).toEqual({ enabled: true, vision_enabled: true });
      const off = await switchTo({ enabled: false, vision_enabled: false }).then((r) => r.json());
      expect(off.media).toEqual({ enabled: false, vision_enabled: false });
    });

    it("validates the borderline score and the LLM model, provider and call cap", async () => {
      const token = await as("admin");
      const { updated_by: _u, updated_at: _t, publishing: _pub, media: _media, ...current } = await fetch(`${base}/api/v1/regional/settings`).then((r) => r.json());
      const { telegram_legal_ref: _l, ...llm } = current.llm;
      const body = { ...current, llm };
      const put = (b) => fetch(`${base}/api/v1/regional/settings`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": token }, body: JSON.stringify(b) });
      const thresholds = (t) => ({ ...body, thresholds: { ...body.thresholds, ...t } });
      expect((await put(thresholds({ region_min_score: 40, region_borderline_score: 41 }))).status).toBe(422);
      expect((await put(thresholds({ region_borderline_score: 0 }))).status).toBe(422);
      expect((await put({ ...body, llm: { ...llm, max_daily_calls: 0 } })).status).toBe(422);
      expect((await put({ ...body, llm: { ...llm, max_daily_calls: 20001 } })).status).toBe(422);
      expect((await put({ ...body, llm: { ...llm, provider: "paid-example" } })).status).toBe(422);
      expect((await put({ ...body, llm: { ...llm, model: "bad model!" } })).status).toBe(422);
      expect((await put({ ...body, llm: { ...llm, extra: true } })).status).toBe(422);
      const saved = await put({ ...thresholds({ region_min_score: 50, region_borderline_score: 30 }), llm: { ...llm, model: "example-model:14b", max_daily_calls: 1000 } }).then((r) => r.json());
      expect(saved.thresholds.region_borderline_score).toBe(30);
      expect(saved.llm).toMatchObject({ provider: "ollama", model: "example-model:14b", max_daily_calls: 1000 });
      const status = await fetch(`${base}/api/v1/regional/llm/status`).then((r) => r.json());
      expect(status).toMatchObject({ model: "example-model:14b", max_daily_calls: 1000 });
      const { region_borderline_score: _b, ...noBorderline } = body.thresholds;
      const defaulted = await put({ ...body, thresholds: { ...noBorderline, region_min_score: 41 }, llm: { ...llm, model: null } }).then((r) => r.json());
      expect(defaulted.thresholds.region_borderline_score).toBe(20);
      expect(defaulted.llm.model).toBeNull();
    });
  });
});
