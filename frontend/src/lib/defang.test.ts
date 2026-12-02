import { describe, expect, it } from "vitest";
import { defang } from "./defang";

describe("defang", () => {
  it.each([
    ["url", "https://evil.example.net/a.php?x=1", "hxxps[://]evil[.]example[.]net/a[.]php?x=1"],
    ["url", "http://198.51.100.7:8080/gate", "hxxp[://]198[.]51[.]100[.]7:8080/gate"],
    ["domain", "login-example.com", "login-example[.]com"],
    ["ipv4", "203.0.113.9", "203[.]0[.]113[.]9"],
    ["ipv6", "2001:db8::bad", "2001[:]db8[:][:]bad"],
    ["email", "ceo@phish.example.org", "ceo[@]phish[.]example[.]org"],
  ])("%s %s", (type, value, out) => {
    expect(defang(value, type)).toBe(out);
  });

  it("leaves hashes untouched", () => {
    const sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    expect(defang(sha, "sha256")).toBe(sha);
  });

  it("defangs unknown types conservatively (dots and schemes)", () => {
    expect(defang("ftp://x.example.com", "unknown")).toBe("fxp[://]x[.]example[.]com");
  });
});
