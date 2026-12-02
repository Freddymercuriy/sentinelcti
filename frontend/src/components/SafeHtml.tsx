"use client";

import { Fragment, useMemo, type ReactNode } from "react";

/**
 * HIBP breach descriptions arrive as HTML already sanitized server-side with nh3. Instead of trusting that with
 * dangerouslySetInnerHTML, we parse it inertly (DOMParser never executes scripts or loads resources) and rebuild
 * a React tree from a tiny allowlist: p, br, em, strong, b, i, ul, ol, li and https links. Everything else is
 * reduced to its text content, attributes other than a safe href are dropped. Defence in depth for a
 * third-party string.
 */
const BLOCK = new Set(["script", "style", "iframe", "object", "embed", "template", "noscript", "svg", "math", "img", "video", "audio"]);
const ALLOWED = new Set(["p", "br", "em", "strong", "b", "i", "ul", "ol", "li", "a"]);

function convert(node: Node, key: string): ReactNode {
  if (node.nodeType === Node.TEXT_NODE) return node.textContent;
  if (node.nodeType !== Node.ELEMENT_NODE) return null;
  const el = node as Element;
  const tag = el.tagName.toLowerCase();
  if (BLOCK.has(tag)) return null;
  const children = Array.from(el.childNodes).map((c, i) => convert(c, `${key}.${i}`));
  if (!ALLOWED.has(tag)) return <Fragment key={key}>{children}</Fragment>;
  if (tag === "br") return <br key={key} />;
  if (tag === "a") {
    const href = el.getAttribute("href") ?? "";
    let ok = false;
    try {
      ok = new URL(href).protocol === "https:";
    } catch {
      ok = false;
    }
    if (!ok) return <Fragment key={key}>{children}</Fragment>;
    return (
      <a key={key} href={href} target="_blank" rel="noopener noreferrer nofollow" className="text-sky-300 underline">
        {children}
      </a>
    );
  }
  const Tag = tag as "p" | "em" | "strong" | "b" | "i" | "ul" | "ol" | "li";
  return <Tag key={key}>{children}</Tag>;
}

export function SafeHtml({ html, className }: { html: string | null | undefined; className?: string }) {
  const nodes = useMemo(() => {
    if (!html || typeof DOMParser === "undefined") return null;
    const doc = new DOMParser().parseFromString(html, "text/html");
    return Array.from(doc.body.childNodes).map((n, i) => convert(n, String(i)));
  }, [html]);
  return <div className={className}>{nodes}</div>;
}
