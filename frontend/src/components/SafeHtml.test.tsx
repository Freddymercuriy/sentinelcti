import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SafeHtml } from "./SafeHtml";

describe("SafeHtml (allowlist renderer for server-sanitized breach descriptions)", () => {
  it("keeps paragraphs, emphasis and https links (opened safely)", () => {
    const { container } = render(<SafeHtml html={'<p>In <strong>2025</strong> the <em>vendor</em> was hit. <a href="https://example.net/n">Notice</a></p>'} />);
    expect(container.querySelector("p strong")?.textContent).toBe("2025");
    const a = container.querySelector("a");
    expect(a?.getAttribute("href")).toBe("https://example.net/n");
    expect(a?.getAttribute("rel")).toBe("noopener noreferrer nofollow");
    expect(a?.getAttribute("target")).toBe("_blank");
  });

  it("drops scripts, event handlers, styles and non-https links but keeps their text", () => {
    const { container } = render(
      <SafeHtml html={'<p onclick="x()" style="color:red">Hi<script>alert(1)</script><img src=x onerror=alert(1)><a href="javascript:alert(1)">bad</a><iframe src="https://e"></iframe></p>'} />,
    );
    expect(container.innerHTML).not.toMatch(/script|onclick|onerror|style=|iframe|img|javascript:/i);
    expect(container.textContent).toBe("Hibad");
    expect(container.querySelector("a")).toBeNull();
  });

  it("renders nothing for empty input", () => {
    const { container } = render(<SafeHtml html={null} />);
    expect(container.textContent).toBe("");
  });
});
