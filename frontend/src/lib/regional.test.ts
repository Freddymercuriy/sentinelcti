import { describe, expect, it } from "vitest";
import {
  borderlineError,
  buildConfig,
  classifierLabel,
  confidencePercent,
  cveParam,
  httpsUrlError,
  incidentCountries,
  incidentQuery,
  incidentSources,
  legalRefError,
  maxDailyCallsError,
  modelNameError,
  redactionSummary,
  sourceKeyError,
  sourceRefError,
  summarySourceLabel,
  isOnion,
  isPolicyLocked,
  isTelegram,
  requiredSourceType,
  targetError,
  telegramMessageLink,
  vulnHref,
  type IncidentFilterState,
} from "./regional";

describe("regional form rules", () => {
  it("requires a well-formed legal reference", () => {
    expect(legalRefError("")).toBe("A legal reference is required");
    expect(legalRefError("x")).toBe("2-64 characters");
    expect(legalRefError("L".repeat(65))).toBe("2-64 characters");
    expect(legalRefError("LIA <script>")).toMatch(/only/);
    expect(legalRefError(" LIA-REG-2026-01 ")).toBeNull();
  });

  it("checks source keys and https URLs", () => {
    expect(sourceKeyError("uzcert_rss")).toBeNull();
    expect(sourceKeyError("UZCERT")).not.toBeNull();
    expect(sourceKeyError("_x")).not.toBeNull();
    expect(httpsUrlError("https://cert.example/feed/")).toBeNull();
    expect(httpsUrlError("http://cert.example/feed/")).toBe("Must be an https URL");
    expect(httpsUrlError("https://u:p@cert.example/")).toBe("No credentials in the URL");
    expect(httpsUrlError("not a url")).toBe("Not a valid URL");
  });

  it("builds the per-connector config", () => {
    expect(buildConfig("rss", " https://cert.example/feed/ ", [])).toEqual({ url: "https://cert.example/feed/" });
    expect(buildConfig("gdelt", "ransomware", [])).toEqual({ query: "ransomware", countries: ["UZ", "KZ", "KG", "TI", "TX"] });
    expect(buildConfig("ransomwarelive", "", ["UZ"])).toEqual({ countries: ["UZ"] });
    expect(buildConfig("telegram_web", "@example_channel", [])).toEqual({ username: "example_channel" });
    expect(buildConfig("telegram_mtproto", "https://t.me/example_channel", [])).toEqual({ username: "example_channel" });
    expect(buildConfig("onion", "http://x.onion", [])).toEqual({ base_url: "http://x.onion", list_paths: ["/"] });
  });

  it("validates the connector target", () => {
    expect(targetError("telegram_web", "@ab")).not.toBeNull();
    expect(targetError("telegram_web", "example_channel")).toBeNull();
    expect(targetError("telegram_mtproto", "1channel_9")).toBeNull();
    expect(targetError("telegram_mtproto", "https://t.me/+AbCdEfGh1234")).not.toBeNull();
    expect(targetError("telegram_web", "a".repeat(33))).not.toBeNull();
    expect(targetError("onion", `http://${"a".repeat(56)}.onion`)).toBeNull();
    expect(targetError("onion", "http://short.onion")).not.toBeNull();
    expect(targetError("gdelt", "q".repeat(201))).not.toBeNull();
  });

  it("requires a source reference for actors and campaigns only", () => {
    expect(sourceRefError("actor", "")).not.toBeNull();
    expect(sourceRefError("campaign", " ")).not.toBeNull();
    expect(sourceRefError("actor", "https://vendor.example/report")).toBeNull();
    expect(sourceRefError("city", "")).toBeNull();
  });

  it("summarizes masked placeholders", () => {
    expect(redactionSummary({ phone: 1, email: 2, card: 0 })).toBe("masked: 2 email, 1 phone");
    expect(redactionSummary({})).toBe("");
  });
});

describe("regional incident helpers", () => {
  it("formats confidence as a whole percent", () => {
    expect(confidencePercent(0.6)).toBe("60%");
    expect(confidencePercent(0.975)).toBe("98%");
    expect(confidencePercent(0)).toBe("0%");
    expect(confidencePercent(1.2)).toBe("100%");
    expect(confidencePercent(Number.NaN)).toBe("—");
    expect(confidencePercent(null)).toBe("—");
  });

  it("labels countries, sources, summaries and classifiers", () => {
    expect(incidentCountries({ countries: ["UZ", "KZ"], global_critical: false })).toBe("UZ, KZ");
    expect(incidentCountries({ countries: [], global_critical: true })).toBe("Global");
    expect(incidentCountries({ countries: [], global_critical: false })).toBe("—");
    expect(incidentSources({ source_count: 3, independent_source_count: 2 })).toBe("3 (2 independent)");
    expect(summarySourceLabel("llm")).toBe("LLM");
    expect(summarySourceLabel("analyst")).toBe("analyst");
    expect(summarySourceLabel(null)).toBe("unknown");
    expect(classifierLabel("llm:example-model:7b")).toBe("LLM example-model:7b");
    expect(classifierLabel("rules")).toBe("rules");
    expect(classifierLabel(null)).toBe("—");
  });

  it("accepts only well-formed CVE ids for vulnerability links", () => {
    expect(cveParam("CVE-2024-3400")).toBe("CVE-2024-3400");
    expect(cveParam(" cve-2026-1234567 ")).toBe("CVE-2026-1234567");
    expect(cveParam("CVE-2024-123")).toBeNull();
    expect(cveParam("CVE-2024-3400<script>")).toBeNull();
    expect(cveParam(null)).toBeNull();
    expect(vulnHref("CVE-2024-3400")).toBe("/vulnerabilities?cve=CVE-2024-3400");
  });

  it("builds the incident query, leaving empty or invalid filters to the backend", () => {
    const empty: IncidentFilterState = { country: "", category: "", severity: "", source: "", reviewStatus: "", globalCritical: "", q: "  " };
    expect(Object.values(incidentQuery(empty)).every((v) => v === undefined)).toBe(true);
    expect(incidentQuery({ ...empty, country: "UZ", category: "data_leak", severity: "high", source: "example_rss", reviewStatus: "irrelevant", globalCritical: "false", q: " leak " })).toEqual({
      country: "UZ",
      category: "data_leak",
      severity: "high",
      source: "example_rss",
      review_status: "irrelevant",
      global_critical: "false",
      q: "leak",
    });
    expect(incidentQuery({ ...empty, source: "Not-A-Key" }).source).toBeUndefined();
    expect(String(incidentQuery({ ...empty, q: "x".repeat(250) }).q)).toHaveLength(200);
  });

  it("validates the Stage 2 settings fields", () => {
    expect(borderlineError(20, 40)).toBeNull();
    expect(borderlineError(40, 40)).toBeNull();
    expect(borderlineError(41, 40)).toBe("Must not exceed the region score threshold");
    expect(borderlineError(0, 40)).toBe("1-100");
    expect(borderlineError(2.5, 40)).toBe("1-100");
    expect(modelNameError("")).toBeNull();
    expect(modelNameError("example-model:7b")).toBeNull();
    expect(modelNameError("org/example_model-1.5:q4")).toBeNull();
    expect(modelNameError("bad model")).not.toBeNull();
    expect(modelNameError(":leading")).not.toBeNull();
    expect(modelNameError("m".repeat(101))).toBe("At most 100 characters");
    expect(maxDailyCallsError(500)).toBeNull();
    expect(maxDailyCallsError(0)).toBe("1-20000");
    expect(maxDailyCallsError(20001)).toBe("1-20000");
    expect(maxDailyCallsError(1.5)).toBe("1-20000");
  });
});

describe("telegram helpers", () => {
  it("accepts only real t.me message links", () => {
    expect(telegramMessageLink("https://t.me/example_channel/101")).toBe("https://t.me/example_channel/101");
    for (const bad of [null, "", "https://t.me/example_channel", "https://evil.example/example_channel/1", "javascript:alert(1)", "https://t.me/s/example_channel/1"]) {
      expect(telegramMessageLink(bad)).toBeNull();
    }
  });

  it("knows both Telegram connectors", () => {
    expect(isTelegram("telegram_web")).toBe(true);
    expect(isTelegram("telegram_mtproto")).toBe(true);
    expect(isTelegram("rss")).toBe(false);
    expect(isTelegram(null)).toBe(false);
  });
});

describe("onion helpers (stage 6)", () => {
  it("recognizes onion sources, the locked policies and the required source types", () => {
    expect(isOnion("onion")).toBe(true);
    expect(isOnion("rss")).toBe(false);
    expect(isOnion(undefined)).toBe(false);
    expect(isPolicyLocked("onion")).toBe(true);
    expect(isPolicyLocked("ransomwarelive")).toBe(true);
    expect(isPolicyLocked("telegram_web")).toBe(false);
    expect(requiredSourceType("onion")).toBe("onion_site");
    expect(requiredSourceType("telegram_mtproto")).toBe("telegram_channel");
    expect(requiredSourceType("html")).toBeNull();
  });
});
