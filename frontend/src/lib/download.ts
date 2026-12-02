import type { ApiClient, Query } from "./api";

function sanitizeFilename(name: string): string {
  // Drop any path component, control characters and reserved characters; keep it short.
  const base = name.split(/[\\/]/).pop()?.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, "") ?? "";
  const trimmed = base.replace(/^\.+/, "").trim().slice(0, 200);
  return trimmed;
}

/** Filename from a Content-Disposition header; RFC 5987 `filename*` wins over `filename`. */
export function filenameFromDisposition(header: string | null, fallback: string): string {
  if (header) {
    const star = /filename\*\s*=\s*([^']*)'[^']*'([^;]+)/i.exec(header);
    if (star?.[2]) {
      try {
        const name = sanitizeFilename(decodeURIComponent(star[2].trim().replace(/^"|"$/g, "")));
        if (name) return name;
      } catch {
        /* malformed percent-encoding: fall through */
      }
    }
    const plain = /filename\s*=\s*(?:"([^"]*)"|([^;]+))/i.exec(header);
    const raw = plain?.[1] ?? plain?.[2];
    if (raw) {
      const name = sanitizeFilename(raw.trim());
      if (name) return name;
    }
  }
  return fallback;
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  a.style.display = "none";
  document.body.appendChild(a);
  try {
    a.click();
  } finally {
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

/**
 * Authenticated download: fetch through the API client (so 401/403/429 behave like every other call),
 * then save the body under the server-provided filename. Returns the filename used.
 */
export async function downloadFile(client: ApiClient, path: string, query: Query | undefined, fallbackName: string) {
  const res = await client.raw(path, query);
  const blob = await res.blob();
  const name = filenameFromDisposition(res.headers.get("content-disposition"), fallbackName);
  saveBlob(blob, name);
  return name;
}
