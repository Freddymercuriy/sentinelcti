import { describe, expect, it } from "vitest";
import { buildConfig, httpsUrlError, legalRefError, redactionSummary, sourceKeyError, sourceRefError, targetError } from "./regional";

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
    expect(buildConfig("telegram_web", "@example_channel", [])).toEqual({ channel: "example_channel" });
    expect(buildConfig("onion", "http://x.onion", [])).toEqual({ base_url: "http://x.onion", list_paths: ["/"] });
  });

  it("validates the connector target", () => {
    expect(targetError("telegram_web", "@ab")).not.toBeNull();
    expect(targetError("telegram_web", "example_channel")).toBeNull();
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
