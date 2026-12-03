import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_PREFS, htmlAttributes, parsePrefs, prefCookie } from "./prefs";
import { PrefsProvider, usePrefs } from "./usePrefs";

const cookies = (values: Record<string, string>) => (name: string) => values[name];

describe("display preferences", () => {
  it("reads the cookies and falls back to the defaults for anything unknown", () => {
    expect(parsePrefs(cookies({}))).toEqual(DEFAULT_PREFS);
    expect(parsePrefs(cookies({ sentinel_theme: "light", sentinel_density: "compact", sentinel_nav: "rail" }))).toEqual({ theme: "light", density: "compact", nav: "rail" });
    // a cookie is user-controlled: a value outside the list never reaches the markup
    expect(parsePrefs(cookies({ sentinel_theme: '"><script>', sentinel_density: "huge", sentinel_nav: "" }))).toEqual(DEFAULT_PREFS);
  });

  it("stamps only the non-default choices on <html>", () => {
    expect(htmlAttributes(DEFAULT_PREFS)).toEqual({});
    expect(htmlAttributes({ theme: "dark", density: "compact", nav: "rail" })).toEqual({ "data-theme": "dark", "data-density": "compact", "data-nav": "rail" });
    expect(htmlAttributes({ theme: "light", density: "comfortable", nav: "full" })).toEqual({ "data-theme": "light" });
  });

  it("writes a first-party, year-long, lax cookie", () => {
    expect(prefCookie("sentinel_theme", "dark")).toBe("sentinel_theme=dark; Path=/; Max-Age=31536000; SameSite=Lax");
  });
});

function Probe() {
  const { theme, density, nav, set } = usePrefs();
  return (
    <div>
      <output>{`${theme}/${density}/${nav}`}</output>
      <button onClick={() => set("theme", "light")}>light</button>
      <button onClick={() => set("theme", "system")}>system</button>
      <button onClick={() => set("density", "compact")}>compact</button>
      <button onClick={() => set("nav", "rail")}>rail</button>
    </div>
  );
}

describe("PrefsProvider", () => {
  afterEach(() => {
    for (const a of ["data-theme", "data-density", "data-nav"]) document.documentElement.removeAttribute(a);
    for (const c of ["sentinel_theme", "sentinel_density", "sentinel_nav"]) document.cookie = `${c}=; Max-Age=0; Path=/`;
  });

  it("applies a change to <html> at once and remembers it in a cookie", async () => {
    render(
      <PrefsProvider initial={{ theme: "dark", density: "comfortable", nav: "full" }}>
        <Probe />
      </PrefsProvider>,
    );
    expect(screen.getByRole("status")).toHaveTextContent("dark/comfortable/full");
    await userEvent.click(screen.getByRole("button", { name: "light" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    expect(document.cookie).toContain("sentinel_theme=light");
    await userEvent.click(screen.getByRole("button", { name: "compact" }));
    await userEvent.click(screen.getByRole("button", { name: "rail" }));
    expect(document.documentElement).toHaveAttribute("data-density", "compact");
    expect(document.documentElement).toHaveAttribute("data-nav", "rail");
    expect(screen.getByRole("status")).toHaveTextContent("light/compact/rail");
    // "follow the system" removes the attribute, so the OS setting decides again
    await userEvent.click(screen.getByRole("button", { name: "system" }));
    expect(document.documentElement).not.toHaveAttribute("data-theme");
    expect(document.cookie).toContain("sentinel_theme=system");
    expect(document.documentElement).toHaveAttribute("data-density", "compact");
  });

  it("works without a provider: defaults, and set() is a no-op", () => {
    render(<Probe />);
    expect(screen.getByRole("status")).toHaveTextContent("system/comfortable/full");
    act(() => screen.getByRole("button", { name: "light" }).click());
    expect(document.documentElement).not.toHaveAttribute("data-theme");
  });
});
