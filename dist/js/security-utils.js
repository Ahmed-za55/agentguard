/**
 * AgentGuard Self-Hardening Security Primitives (v5 - Sprint 13)
 * Zero-dependency ES module for browser and Node.js 22+.
 */

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const ALLOWED_SCHEMES = new Set(["http:", "https:"]);

/**
 * Strict HTML/SVG entity escaping to prevent XSS in any template string.
 */
export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

/**
 * Recursively strip dangerous Prototype Pollution keys (__proto__, constructor, prototype)
 * and enforce a maximum JSON nesting depth to prevent stack/CPU DoS.
 */
export function sanitizeJsonObject(obj, maxDepth = 20, depth = 0) {
  if (depth > maxDepth) {
    throw new Error(`JSON nesting depth exceeded maximum limit (${maxDepth}).`);
  }
  if (obj === null || typeof obj !== "object") {
    return obj;
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => sanitizeJsonObject(item, maxDepth, depth + 1));
  }
  const clean = Object.create(null);
  for (const key of Object.keys(obj)) {
    if (DANGEROUS_KEYS.has(key)) {
      continue;
    }
    clean[key] = sanitizeJsonObject(obj[key], maxDepth, depth + 1);
  }
  return Object.assign({}, clean);
}

/**
 * Strictly validate target URLs to allow ONLY http: and https: schemes.
 * Rejects javascript:, data:, vbscript:, file:, etc.
 */
export function validateTargetUrl(rawUrl, baseHref = null) {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    throw new Error("A target URL is required.");
  }
  if (/^(javascript|data|vbscript|file|blob):/i.test(trimmed)) {
    throw new Error(`Disallowed URL scheme in "${trimmed.slice(0, 40)}". Only http: and https: are permitted.`);
  }
  const fallbackBase =
    baseHref || (typeof window !== "undefined" ? window.location.href : "http://localhost/");
  let parsed;
  try {
    parsed = new URL(trimmed, fallbackBase);
  } catch (err) {
    throw new Error(`Invalid target URL: ${err.message}`);
  }
  if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
    throw new Error(`Disallowed URL scheme "${parsed.protocol}". Only http: and https: are permitted.`);
  }
  return parsed.href;
}

const KNOWN_FILE_EXT_RE = /\.(?:html?|json|m?js|cjs|css|txt|xml|svg|md|ya?ml|hocon)$/i;

/**
 * Normalize a site or deployment base URL into a canonical directory URL (ending with "/")
 * while preserving dotted directory subpaths (e.g. /app.v2, /v1.0) and stripping file names,
 * query strings, and hash fragments.
 */
export function normalizeDirectoryBaseUrl(rawUrl, baseHref = null) {
  const validated = validateTargetUrl(rawUrl, baseHref);
  const parsed = new URL(validated);
  parsed.search = "";
  parsed.hash = "";
  if (!parsed.pathname.endsWith("/")) {
    const lastSegment = parsed.pathname.split("/").pop() || "";
    if (KNOWN_FILE_EXT_RE.test(lastSegment)) {
      parsed.pathname = parsed.pathname.replace(/\/[^/]*$/, "/");
    } else {
      parsed.pathname = `${parsed.pathname}/`;
    }
  }
  return parsed.href;
}

/**
 * Wrap fetch with AbortController timeout and maxBytes cap to prevent DoS / JSON bombs.
 */
export async function safeFetchText(
  url,
  { timeoutMs = 8000, maxBytes = 2 * 1024 * 1024, fetchImpl = globalThis.fetch } = {}
) {
  const safeUrl = validateTargetUrl(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchImpl(safeUrl, {
      method: "GET",
      mode: "cors",
      signal: controller.signal,
    });

    let finalUrl = safeUrl;
    if (res.url !== undefined) {
      if (res.url === null || typeof res.url !== "string") {
        return {
          ok: false,
          status: res.status,
          url: null,
          headers: res.headers,
          text: null,
          error: "Missing or malformed final response URL.",
        };
      }
      if (res.url.trim()) {
        try {
          finalUrl = validateTargetUrl(res.url);
        } catch {
          return {
            ok: false,
            status: res.status,
            url: null,
            headers: res.headers,
            text: null,
            error: "Disallowed or malformed redirect target URL.",
          };
        }
      }
    }

    const contentLen = res.headers?.get?.("content-length");
    if (contentLen && Number(contentLen) > maxBytes) {
      controller.abort();
      return {
        ok: false,
        status: res.status,
        url: finalUrl,
        headers: res.headers,
        text: null,
        error: `Response Content-Length (${contentLen} bytes) exceeds ${maxBytes}-byte safety limit.`,
      };
    }

    const text = await res.text();
    const byteLength = new TextEncoder().encode(text).byteLength;
    if (byteLength > maxBytes) {
      return {
        ok: false,
        status: res.status,
        url: finalUrl,
        headers: res.headers,
        text: null,
        error: `Response size (${byteLength} bytes) exceeds ${maxBytes}-byte safety limit.`,
      };
    }

    return {
      ok: res.ok,
      status: res.status,
      url: finalUrl,
      headers: res.headers,
      text,
      error: res.ok ? null : `HTTP ${res.status}`,
    };
  } catch (err) {
    const msg =
      err?.name === "AbortError"
        ? `Request timed out after ${timeoutMs}ms`
        : err?.message || "Network / CORS fetch failed";
    return {
      ok: false,
      status: 0,
      headers: null,
      text: null,
      error: msg,
    };
  } finally {
    clearTimeout(timer);
  }
}
