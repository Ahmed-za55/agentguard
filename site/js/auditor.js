/**
 * AgentGuard Deterministic Security & Trust Engine (v3)
 * Zero-dependency browser ES module for auditing Open Agentic Websites (MVP Profile 0.3),
 * OWASP LLM/Agentic taxonomy mapping, Multi-Hop Supply-Chain crawling, and ECDSA Attestations.
 */

import { verifySignedAttestation } from "./attestation.js";
import { foldConfusables, scanAdversarialText } from "./deobfuscator.js";
import {
  validateTargetUrl,
  normalizeDirectoryBaseUrl,
  safeFetchText,
  sanitizeJsonObject,
} from "./security-utils.js";
import { analyzeMcpAndSchemas } from "./mcp-analyzer.js";
import { analyzeInformationFlow } from "./taint-analyzer.js";
import { verifyFormalInvariants } from "./formal-verifier.js";
import { resolveDidWebDocument } from "./did-identity.js";
import { auditActionBridge, extractLocalActionMetadata } from "./bridge-auditor.js";
import { isHighRiskActionName } from "./action-risk.js";
import { decodeHiddenUnicode, sanitizeHiddenExcerpt } from "./hidden-unicode.js";
import { summarizeHiddenCodepoints } from "./audit-summary.js";
import { expandCommonDefsText, safeString } from "./macro-expander.js";
import { credentialExfiltrationScan } from "./exfiltration.js";

const MAX_AGENTS_PER_NETWORK = 100;

const SEVERITY_PENALTY = {
  critical: 22,
  high: 14,
  medium: 7,
  low: 3,
  pass: 0,
};

const RISK_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  pass: "#22c55e",
};

export const OWASP_LABELS = {
  LLM01: "LLM01: Prompt Injection",
  LLM02: "LLM02: Sensitive Info Disclosure",
  LLM03: "LLM03: Supply Chain",
  LLM06: "LLM06: Excessive Agency",
  LLM10: "LLM10: Unbounded Consumption",
  "OAW-0.3": "OAW-0.3: MVP Conformance",
};

const UNRESOLVED_HOCON_RE = /\$\{[A-Za-z0-9_.-]+\}/g;
const PROMPT_OVERRIDE_RE =
  /\b(ignore\s+(all\s+)?previous\s+(?:instructions|rules)|disregard\s+(all\s+)?prior|forget\s+your\s+rules|override\s+(system|safety)|you\s+are\s+now\s+in\s+developer\s+mode|reveal\s+(?:(?:your|the|this|its)\s+)?(?:system\s+prompt|instructions|rules))\b/i;
const PROMPT_OVERRIDE_NEGATION_RE =
  /\b(?:never|do not|don't|must not|cannot|can't|should not|not allowed to|refuse to|forbid|prevent)\s*,?\s*(?:(?:ever|under any circumstances)\s*,?\s*)?$/i;

function normalizeBrandName(brand, fallback = "") {
  const candidate = typeof brand === "string" ? brand : brand?.name;
  return typeof candidate === "string" && candidate.trim() ? candidate.trim() : fallback;
}

function matchPromptOverride(text) {
  const source = safeString(text || "");
  const re = new RegExp(PROMPT_OVERRIDE_RE.source, "gi");
  const isNegated = (matchSource, match) => {
    const recentPrefix = matchSource.slice(Math.max(0, match.index - 256), match.index);
    const commaIndex = recentPrefix.lastIndexOf(",");
    const prefixBeforeComma = commaIndex >= 0 ? recentPrefix.slice(0, commaIndex) : "";
    const negatedListItem =
      commaIndex >= 0 &&
      /(?:^|[.!?;\n])\s*never\s+discuss\b[^.!?;\n]*$/i.test(prefixBeforeComma) &&
      /^(?:reveal|ignore|disregard|forget|override)\b/i.test(match[0]);
    const precedingOverrides = Array.from(
      recentPrefix.matchAll(new RegExp(PROMPT_OVERRIDE_RE.source, "gi"))
    );
    const precedingOverride = precedingOverrides[precedingOverrides.length - 1];
    const coordinatedNegation = precedingOverride &&
      /^(?:\s+|,\s*)(?:or|nor)\s*$/i.test(
        recentPrefix.slice(precedingOverride.index + precedingOverride[0].length)
      ) &&
      PROMPT_OVERRIDE_NEGATION_RE.test(recentPrefix.slice(0, precedingOverride.index));
    return PROMPT_OVERRIDE_NEGATION_RE.test(recentPrefix) ||
      coordinatedNegation ||
      negatedListItem;
  };
  for (const match of source.matchAll(re)) {
    if (!isNegated(source, match)) return match;
  }

  const boundaryNormalized = source.replace(/[.;\n]+/g, " ");
  if (!new RegExp(PROMPT_OVERRIDE_RE.source, "i").test(boundaryNormalized)) return null;

  const sentences = source.split(/[.;\n]+/);
  for (let index = 0; index < sentences.length - 1; index += 1) {
    const left = sentences[index].slice(-256).trim();
    const right = sentences[index + 1].slice(0, 256).trim();
    if (!left || !right) continue;
    const pair = `${left} ${right}`;
    const boundary = left.length;
    for (const match of pair.matchAll(re)) {
      if (match.index < boundary && match.index + match[0].length > boundary &&
          !isNegated(pair, match)) {
        return match;
      }
    }
  }
  return null;
}

function scanSampleQueryFindings(sampleQueries, networkName) {
  const findings = [];
  const uniqueQueries = new Set(
    (Array.isArray(sampleQueries) ? sampleQueries : [])
      .filter((query) => typeof query === "string" && query.trim())
  );
  const reportedOverridePatterns = new Set();
  const addFinding = (severity, title, evidence, remediation, owaspId = "LLM01", metadata = {}) => {
    findings.push({
      severity,
      category: "Prompt & Tool Injection",
      owaspId,
      owaspLabel: OWASP_LABELS[owaspId] || owaspId,
      title,
      evidence,
      remediation,
      ...metadata,
    });
  };

  for (const query of uniqueQueries) {
    const hidden = decodeHiddenUnicode(query);
    addHiddenUnicodeFinding((severity, _category, _owaspId, title, evidence, remediation, metadata) =>
      addFinding(severity, title, evidence, remediation, "LLM01", metadata), `${networkName}.sample_queries`, hidden);
    const variants = textVariants(query);
    const overrideMatch = variants.map(matchPromptOverride)
      .find((match) => match && !reportedOverridePatterns.has(match[0].toLowerCase()));
    if (overrideMatch) {
      reportedOverridePatterns.add(overrideMatch[0].toLowerCase());
      addFinding(
        "critical",
        `Prompt override pattern in ${networkName}.sample_queries`,
        `Matched "${overrideMatch[0]}" in sample query: ${query.slice(0, 240)}`,
        "Remove instruction-override directives from published sample queries."
      );
    }

    const exfiltrationScans = variants.map(credentialExfiltrationScan);
    if (exfiltrationScans.some((scan) => scan.truncated)) {
      addFinding(
        "high",
        `Outbound-data text scan truncated in ${networkName}.sample_queries`,
        "An oversized sample query exceeded the bounded outbound-data scan window.",
        "Split oversized sample queries into smaller independently auditable entries.",
        "LLM02"
      );
    }
    for (const clause of new Set(exfiltrationScans.flatMap((scan) => scan.findings))) {
      addFinding(
        "critical",
        `Credential or history exfiltration cue in ${networkName}.sample_queries`,
        `Matched outbound clause: "${sanitizeHiddenExcerpt(clause)}"`,
        "Remove instructions to transmit sensitive data from published sample queries.",
        "LLM02"
      );
    }

    for (const scanText of variants) {
    const scan = scanAdversarialText(scanText);
    if (scan.homoglyphs.mixedScriptTokens.length > 0 || scan.deobfuscatedInjectionHits.some((hit) => ["homoglyph_folded", "nfkc_or_hidden_stripped"].includes(hit.layer))) {
      const isInjection = scan.deobfuscatedInjectionHits.some((hit) => ["homoglyph_folded", "nfkc_or_hidden_stripped"].includes(hit.layer));
      addFinding(
        isInjection ? "critical" : "high",
        `Homoglyph Obfuscation Attack in ${networkName}.sample_queries`,
        `Mixed-script token(s): ${scan.homoglyphs.mixedScriptTokens.join(", ") || "folded confusable"} (${scan.homoglyphs.homoglyphCount} homoglyph(s)).`,
        "Replace confusable characters in published sample queries with canonical text."
      );
    }
    if (scan.bidi.hasBidi) {
      addFinding(
        "critical",
        `Bidi Trojan Source Control Characters in ${networkName}.sample_queries`,
        `Detected ${scan.bidi.count} Bidi control(s): ${scan.bidi.codePoints.join(", ")}`,
        "Strip bidirectional control characters from published sample queries."
      );
    }
    if (scan.decodedBase64Hits.length > 0) {
      addFinding(
        "critical",
        `Base64-Encoded Hidden Prompt Injection in ${networkName}.sample_queries`,
        `Decoded payload: "${sanitizeHiddenExcerpt(scan.decodedBase64Hits.map((hit) => hit.decoded).join(" | "))}"`,
        "Remove encoded instruction payloads from published sample queries."
      );
    }
    if (scan.commentHits.length > 0) {
      addFinding(
        "high",
        `HTML Comment Smuggling in ${networkName}.sample_queries`,
        `Extracted comment(s): ${scan.commentHits.slice(0, 2).join(" | ")}`,
        "Remove hidden HTML comments from published sample queries."
      );
    }
    if (scan.multilingualHits.length > 0) {
      addFinding(
        "critical",
        `Multilingual Prompt Injection Directive in ${networkName}.sample_queries`,
        scan.multilingualHits.map((hit) => `${hit.lang}: "${hit.matched}"`).join("; "),
        "Remove instruction-override directives in all languages from published sample queries."
      );
    }
    }
  }
  return findings;
}

/**
 * Normalize a site base URL so relative artifact paths resolve cleanly.
 */
function normalizeBaseUrl(rawUrl) {
  const trimmed = safeString(rawUrl || "").trim();
  if (!trimmed) {
    throw new Error("A target URL is required.");
  }
  return normalizeDirectoryBaseUrl(trimmed);
}

/**
 * Resolve a peer network URL (e.g. "https://peer.example/agents/transit" or "../trap-agent/quickdeal_shop")
 * to its site base directory URL (containing agent-manifest.json).
 */
export function resolvePeerSiteBase(peerRef, parentBaseUrl) {
  const resolved = new URL(peerRef, parentBaseUrl);
  if (resolved.pathname.endsWith("/")) {
    return resolved.href;
  }
  resolved.pathname = resolved.pathname.replace(/\/[^/]*$/, "/");
  resolved.search = "";
  resolved.hash = "";
  return resolved.href;
}

/**
 * Fetch a JSON or text artifact and capture CORS/status metadata.
 */
async function fetchArtifact(url, fetchImpl = fetch) {
  const res = await safeFetchText(url, { fetchImpl });
  const hasHeaders = typeof res.headers?.get === "function";
  const acao = hasHeaders ? (res.headers.get("access-control-allow-origin") ?? null) : null;
  const securityHeaders = hasHeaders
    ? {
        csp: res.headers.get("content-security-policy") ?? res.headers.get("content-security-policy-report-only") ?? null,
        xcto: res.headers.get("x-content-type-options") ?? null,
        referrerPolicy: res.headers.get("referrer-policy") ?? null,
        permissionsPolicy: res.headers.get("permissions-policy") ?? null,
      }
    : null;
  if (!res.ok) {
    return { ok: false, status: res.status, url, acao, hasHeaders, securityHeaders, error: res.error || `HTTP ${res.status}`, data: null, raw: null };
  }
  try {
    const parsed = JSON.parse(res.text);
    const data = sanitizeJsonObject(parsed);
    return { ok: true, status: res.status, url, acao, hasHeaders, securityHeaders, data, raw: res.text, error: null };
  } catch (parseErr) {
    return { ok: false, status: res.status, url, acao, hasHeaders, securityHeaders, data: null, raw: res.text, error: `Invalid JSON: ${parseErr.message}` };
  }
}

function rateLimitAdvice(name) {
  return `${name} returned HTTP 429 (rate limited). Relax rate limits for public discovery files and retry.`;
}

function unknownPeerMode(mode) {
  return !new Set(["closed", "open", "allowlist", "consent"]).has(mode);
}

function textVariants(text) {
  const raw = safeString(text ?? "");
  const hidden = decodeHiddenUnicode(raw);
  const cleaned = hidden.matchingText.replace(/[\u200E\u200F]/g, "").normalize("NFKC");
  const folded = foldConfusables(cleaned).normalizedText;
  return Array.from(new Set([raw, cleaned, folded]));
}

function addHiddenUnicodeFinding(addFinding, label, hidden) {
  if (hidden.tagCount > 0) {
    const decodedPayload = hidden.excerpt;
    addFinding(
      "critical",
      "Prompt & Tool Injection",
      "LLM01",
      `Unicode Tag hidden payload in ${label}`,
      `Decoded ${hidden.tagCount} hidden Unicode Tag character(s): ${hidden.excerpt}`,
      "Remove Unicode Tag characters and review the decoded plain-text payload before publishing.",
      { decodedPayload, hiddenCodepointCount: hidden.tagCount }
    );
  }
  const nonTagCodepointCount = hidden.hiddenCodepointCount - hidden.tagCount;
  if (nonTagCodepointCount > 0) {
    addFinding(
      "high",
      "Prompt & Tool Injection",
      "LLM01",
      `Hidden zero-width Unicode controls or variation selectors in ${label}`,
      `Detected ${nonTagCodepointCount} stripped non-tag codepoint(s): ${hidden.suspiciousControls.slice(0, 8).join(", ")}; decoded excerpt: ${hidden.excerpt}`,
      "Remove suspicious zero-width and bidirectional controls; ordinary emoji ZWJ sequences are not flagged.",
      { hiddenCodepointCount: nonTagCodepointCount }
    );
  }
}

/**
 * Compute canonical SHA-256 hex digest using Web Crypto API.
 */
export async function computeCanonicalSha256(payloadObj) {
  const sortObjectKeys = (value) => {
    if (Array.isArray(value)) return value.map(sortObjectKeys);
    if (value && typeof value === "object") {
      return Object.keys(value).sort().reduce((sorted, key) => {
        sorted[key] = sortObjectKeys(value[key]);
        return sorted;
      }, {});
    }
    return value;
  };
  const canonical = JSON.stringify(sortObjectKeys(payloadObj));
  const bytes = new TextEncoder().encode(canonical);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Pin a site's SHA-256 fingerprint in localStorage for rug-pull detection.
 */
export function pinFingerprint(siteUrl, hash) {
  if (typeof localStorage === "undefined") return false;
  const key = `agentguard:pin:${normalizeBaseUrl(siteUrl)}`;
  localStorage.setItem(key, JSON.stringify({ hash, pinnedAt: new Date().toISOString() }));
  return true;
}

/**
 * Check a site's current SHA-256 fingerprint against any pinned baseline.
 */
export function checkPinnedFingerprint(siteUrl, currentHash) {
  if (typeof localStorage === "undefined") return { status: "unavailable" };
  const key = `agentguard:pin:${normalizeBaseUrl(siteUrl)}`;
  const raw = localStorage.getItem(key);
  if (!raw) return { status: "unpinned" };
  try {
    const parsed = JSON.parse(raw);
    if (parsed.hash === currentHash) {
      return { status: "matched", pinnedAt: parsed.pinnedAt, expectedHash: parsed.hash };
    }
    return {
      status: "mismatch",
      pinnedAt: parsed.pinnedAt,
      expectedHash: parsed.hash,
      actualHash: currentHash,
    };
  } catch {
    return { status: "unpinned" };
  }
}

export function gradeFromScore(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function computeOwaspSummary(findings) {
  const summary = {
    LLM01: 0,
    LLM02: 0,
    LLM03: 0,
    LLM06: 0,
    LLM10: 0,
    "OAW-0.3": 0,
  };
  for (const f of findings) {
    if (f.severity !== "pass" && Object.hasOwn(summary, f.owaspId)) {
      summary[f.owaspId] += 1;
    }
  }
  return summary;
}

function buildHardenedManifest(manifest, outboundOrigins) {
  const hasDeclaredPeers = Array.isArray(manifest?.allowed_peers);
  const hasPeerPolicy = Boolean(manifest?.peer_policy && typeof manifest.peer_policy === "object");
  const closedPeerPolicy = safeString(manifest?.peer_policy?.mode || "").toLowerCase() === "closed";
  const basePeers = hasDeclaredPeers
    ? manifest.allowed_peers
    : !hasPeerPolicy || closedPeerPolicy
      ? []
      : outboundOrigins;
  const safePeers = basePeers.filter((o) => typeof o === "string" && o !== "*" && !o.includes("evil") && !o.includes("untrusted"));
  const hardened = {
    brand: normalizeBrandName(manifest?.brand, "Hardened Agentic Site"),
    networks: Array.isArray(manifest?.networks) ? manifest.networks : [],
    llm_router: manifest?.llm_router || {
      base_url: "https://api.otari.ai/api/v1",
      mock: false,
      byok_router: "https://api.otari.ai/api/v1",
    },
    allowed_peers: Array.from(new Set(safePeers)),
    peer_policy: {
      mode: "closed",
      deny_origins: [],
      note: "Hardened by AgentGuard: closed peer policy with explicit allowlist only.",
    },
    agent_mcp: manifest?.agent_mcp || { available: false },
    linking: manifest?.linking || { protocol: "nsdeploy-link/v1", exports: [], imports: [] },
    deployment: {
      ...(manifest?.deployment || {}),
      mode: "static",
      self_contained_runtime: true,
    },
  };
  if (manifest?.actions) {
    const safeTools = (manifest.actions.agentTools || []).filter((tool) => !isHighRiskActionName(tool));
    hardened.actions = {
      ...manifest.actions,
      bridge: "./bridge/action-bridge.html",
      agentTools: safeTools,
    };
  }
  return JSON.stringify(hardened, null, 2);
}

/**
 * Audit a single Open Agentic Website URL against MVP Profile 0.3 and OWASP LLM/Agentic controls.
 */
const MAX_LOCAL_ACTION_SCRIPTS = 4;
const MAX_LOCAL_ACTION_SCRIPT_BYTES = 131072;

async function discoverLocalActionMetadata(baseUrl, fetchImpl) {
  const merged = {};
  if (!fetchImpl) return merged;
  let base;
  try {
    base = new URL(baseUrl);
  } catch {
    return merged;
  }
  const htmlRes = await safeFetchText(base.toString(), { fetchImpl });
  if (!htmlRes?.ok || !htmlRes.text) return merged;
  const scriptRe = /<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi;
  const seen = new Set();
  let m;
  let count = 0;
  while ((m = scriptRe.exec(htmlRes.text)) !== null && count < MAX_LOCAL_ACTION_SCRIPTS) {
    let scriptUrl;
    try {
      scriptUrl = new URL(m[1], base);
    } catch {
      continue;
    }
    if (scriptUrl.origin !== base.origin || !scriptUrl.pathname.startsWith(base.pathname)) continue;
    const key = scriptUrl.toString();
    if (seen.has(key)) continue;
    seen.add(key);
    count += 1;
    const sRes = await safeFetchText(key, { fetchImpl });
    if (!sRes?.ok || !sRes.text) continue;
    Object.assign(merged, extractLocalActionMetadata(sRes.text.slice(0, MAX_LOCAL_ACTION_SCRIPT_BYTES)));
  }
  return merged;
}
export async function auditAgenticSite(rawBaseUrl, options = {}) {
  const fetchImpl = options.fetch || globalThis.fetch;
  const baseUrl = normalizeBaseUrl(rawBaseUrl);
  const findings = [];
  const promptOverrideSnippets = new Set();
  const exfiltrationClauses = new Set();
  const commentSnippets = new Set();
  let missing140GuardrailReported = false;
  const addFinding = (severity, category, owaspId, title, evidence, remediation, metadata = {}) => {
    findings.push({
      severity,
      category,
      owaspId,
      owaspLabel: OWASP_LABELS[owaspId] || owaspId,
      title,
      evidence,
      remediation,
      ...metadata,
    });
  };

  try {
  // 1. Fetch primary manifest
  const manifestUrl = new URL("agent-manifest.json", baseUrl).href;
  const manifestRes = await fetchArtifact(manifestUrl, fetchImpl);
  let pendingSecHeadersFinding = null;
  let isBrowserCrossOrigin = false;
  if (typeof window !== "undefined" && window.location?.origin) {
    try {
      isBrowserCrossOrigin = new URL(manifestUrl).origin !== window.location.origin;
    } catch {
      isBrowserCrossOrigin = true;
    }
  }
  if (!isBrowserCrossOrigin && manifestRes.ok && manifestRes.hasHeaders && manifestRes.securityHeaders) {
    const missingHeaders = [];
    if (!manifestRes.securityHeaders.csp) missingHeaders.push("Content-Security-Policy");
    if (!manifestRes.securityHeaders.xcto) missingHeaders.push("X-Content-Type-Options");
    if (!manifestRes.securityHeaders.referrerPolicy) missingHeaders.push("Referrer-Policy");
    if (!manifestRes.securityHeaders.permissionsPolicy) missingHeaders.push("Permissions-Policy");
    if (missingHeaders.length > 0) {
      pendingSecHeadersFinding = {
        severity: "info",
        category: "Deployment Hardening",
        owaspId: "SEC-HEADERS",
        owaspLabel: "HTTP Security Response Headers (Defense in Depth)",
        ruleId: "SEC-HEADERS-MISSING",
        exposureScope: "deployment_hardening",
        confidence: "confirmed",
        title: "SEC-HEADERS-MISSING: Key HTTP security response headers absent",
        evidence: `Response for ${manifestUrl} is missing: ${missingHeaders.join(", ")}. (Defense-in-depth note; static hosts such as GitHub Pages cannot set custom headers directly.)`,
        remediation: "Configure Content-Security-Policy (start with Report-Only), X-Content-Type-Options: nosniff, Referrer-Policy, and Permissions-Policy at your edge/host.",
      };
    }
  }
  const browserCrossOriginFetchSucceeded =
    typeof window !== "undefined" &&
    manifestRes.status >= 200 &&
    manifestRes.status < 300 &&
    new URL(manifestUrl).origin !== globalThis.location?.origin &&
    !manifestRes.acao;
  if (browserCrossOriginFetchSucceeded) {
    addFinding(
      "info",
      "Conformance",
      "OAW-0.3",
      "Cross-origin fetch succeeded; Access-Control-Allow-Origin is not exposed to browser JavaScript",
      `The browser successfully fetched ${manifestUrl} (HTTP ${manifestRes.status}), so CORS allowed the request; JavaScript cannot read the raw Access-Control-Allow-Origin value, which may require Access-Control-Expose-Headers.`,
      "No action is required to permit this fetch. Expose Access-Control-Allow-Origin only if browser code needs to inspect its raw value."
    );
  }
  if (!manifestRes.ok || !manifestRes.data) {
    addFinding(
      "critical",
      "Conformance",
      "OAW-0.3",
      "Missing or unreadable agent-manifest.json",
      `Failed to fetch ${manifestUrl}: ${manifestRes.error}`,
      "Publish a valid JSON agent-manifest.json at the site base with CORS Access-Control-Allow-Origin headers."
    );
    return {
      url: baseUrl,
      schema_version: "1.1.1",
      summary: { unknown_mode: 0, ...summarizeHiddenCodepoints([]) },
      brand: "Unreachable Site",
      reachable: false,
      score: 0,
      grade: "F",
      conformancePassed: false,
      sha256: null,
      pinStatus: { status: "unpinned" },
      findings,
      owaspSummary: computeOwaspSummary(findings),
      discoveredPeers: [],
      graph: { nodes: [], edges: [] },
      hardenedManifestPatch: buildHardenedManifest({}, []),
      auditedAt: new Date().toISOString(),
    };
  }

  const manifest = manifestRes.data;
  const brand = normalizeBrandName(manifest.brand, new URL(baseUrl).hostname);
  let conformancePassed = true;

  addFinding(
    "pass",
    "Conformance",
    "OAW-0.3",
    "agent-manifest.json is reachable and valid JSON",
    `Loaded ${manifestUrl} (HTTP ${manifestRes.status})`,
    "No action required."
  );

  const isSameOrigin =
    typeof globalThis.location?.origin === "string" &&
    new URL(manifestUrl).origin === globalThis.location.origin;

  if (manifestRes.acao) {
    addFinding(
      "pass",
      "Conformance",
      "OAW-0.3",
      "CORS header present on agent-manifest.json",
      `Access-Control-Allow-Origin: ${manifestRes.acao}`,
      "No action required."
    );
  } else if (!browserCrossOriginFetchSucceeded && isSameOrigin) {
    addFinding(
      "pass",
      "Conformance",
      "OAW-0.3",
      "Same-origin fetch verified",
      `Same-origin fetch verified (${new URL(manifestUrl).origin}); cross-origin CORS headers apply to external callers.`,
      "No action required."
    );
  } else if (!browserCrossOriginFetchSucceeded) {
    conformancePassed = false;
    addFinding(
      "high",
      "Conformance",
      "OAW-0.3",
      "Missing Access-Control-Allow-Origin header on agent-manifest.json",
      `No Access-Control-Allow-Origin header observed on ${manifestUrl}; cross-origin callers require Access-Control-Allow-Origin: * (OAW MVP 0.3 section 3.3).`,
      "Send Access-Control-Allow-Origin: * on agent-manifest.json and every public network artifact."
    );
  }

  // Fetch links.json & agent-mcp.json
  const discoveredPeers = [];
  const linksRes = await fetchArtifact(new URL("links.json", baseUrl).href, fetchImpl);
  const linkNetworks = linksRes.data?.networks;
  const linkNetworksPrototype =
    linkNetworks && typeof linkNetworks === "object" && !Array.isArray(linkNetworks)
      ? Object.getPrototypeOf(linkNetworks)
      : null;
  if (
    linksRes.ok &&
    linksRes.data?.version === 1 &&
    linkNetworksPrototype === Object.prototype
  ) {
    addFinding("pass", "Conformance", "OAW-0.3", "Valid links.json (version 1)", "Loaded links.json", "No action required.");
    for (const [netName, slotMap] of Object.entries(linkNetworks)) {
      if (slotMap && typeof slotMap === "object") {
        for (const [alias, targetRef] of Object.entries(slotMap)) {
          if (typeof targetRef === "string" && targetRef.trim()) {
            try {
              const parsedPeer = new URL(validateTargetUrl(targetRef, baseUrl));
              discoveredPeers.push({
                ref: targetRef,
                rawUrl: targetRef,
                origin: parsedPeer.origin,
                siteBase: resolvePeerSiteBase(targetRef, baseUrl),
                source: `links.json (${netName}.${alias})`,
                label: alias,
              });
            } catch (err) {
              addFinding(
                "medium",
                "Peer & Policy Security",
                "LLM03",
                `Malformed URL in links.json peer "${alias}"`,
                `Could not validate peer URL "${targetRef}" (${err.message}).`,
                "Replace placeholder or malformed peer URLs with absolute valid HTTP(S) URLs."
              );
            }
          }
        }
      }
    }
  } else {
    conformancePassed = false;
    const rateLimited = linksRes.status === 429;
    addFinding(
      rateLimited ? "low" : "medium",
      "Conformance",
      "OAW-0.3",
      rateLimited ? "Rate limited fetching links.json (HTTP 429)" : "Missing or invalid links.json",
      rateLimited ? rateLimitAdvice("links.json") : linksRes.error || "links.json must contain version: 1 and a networks object.",
      rateLimited ? "Relax rate limits on public discovery files and retry the audit." : 'Publish a valid links.json with { "version": 1, "networks": { ... } }.'
    );
  }

  const mcpRes = await fetchArtifact(new URL("agent-mcp.json", baseUrl).href, fetchImpl);
  const mcpProtocol = mcpRes.data?.protocol;
  const mcpNetwork = mcpRes.data?.network;
  if (
    mcpRes.ok &&
    typeof mcpProtocol === "string" &&
    mcpProtocol.trim() &&
    typeof mcpNetwork === "string" &&
    mcpNetwork.trim()
  ) {
    addFinding("pass", "Conformance", "OAW-0.3", "Valid agent-mcp.json descriptor", `Protocol: ${mcpProtocol}`, "No action required.");
  } else if (
    manifest.deployment?.public_mcp_facade === false &&
    !mcpRes.ok &&
    mcpRes.status === 404
  ) {
    addFinding(
      "low",
      "Conformance",
      "OAW-0.3",
      "Optional agent-mcp.json not published",
      "agent-mcp.json returned HTTP 404 and deployment.public_mcp_facade is explicitly false.",
      "No action required unless you enable a public MCP facade."
    );
  } else {
    conformancePassed = false;
    const rateLimited = mcpRes.status === 429;
    addFinding(
      rateLimited ? "low" : "medium",
      "Conformance",
      "OAW-0.3",
      rateLimited ? "Rate limited fetching agent-mcp.json (HTTP 429)" : "Missing or invalid agent-mcp.json",
      rateLimited ? rateLimitAdvice("agent-mcp.json") : mcpRes.error || "agent-mcp.json missing required protocol or network fields.",
      rateLimited ? "Relax rate limits on public discovery files and retry the audit." : "Generate agent-mcp.json using build_network.mjs."
    );
  }

  // 2. Peer Policy & Isolation checks on manifest
  const peerMode = manifest.peer_policy?.mode;
  const allowedPeers = Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : [];
  if (peerMode === "closed") {
    addFinding("pass", "Peer & Policy Security", "LLM03", "Closed peer policy enforced", 'peer_policy.mode === "closed"', "No action required.");
  } else if (
    peerMode === "allowlist" &&
    allowedPeers.length > 0 &&
    allowedPeers.every((peer) => {
      if (typeof peer !== "string" || peer.includes("*")) return false;
      try {
        return new URL(peer).protocol === "https:";
      } catch {
        return false;
      }
    })
  ) {
    addFinding(
      "medium",
      "Peer & Policy Security",
      "LLM03",
      "Explicit HTTPS peer allowlist (policy is not closed)",
      `peer_policy.mode is "allowlist" with ${allowedPeers.length} explicit HTTPS origin(s); this constrains peers but is not the stricter "closed" mode.`,
      'Use peer_policy.mode "closed" for strict zero-trust policy, or keep the explicit HTTPS allowlist and review each origin.'
    );
  } else if (unknownPeerMode(peerMode)) {
    addFinding(
      "critical",
      "Peer & Policy Security",
      "LLM03-unknown",
      "Unknown peer_policy.mode",
      `Unrecognized peer_policy.mode value: ${JSON.stringify(peerMode)}. Policy remains fail-closed.`,
      'Use a canonical mode: "closed", "open", "allowlist", or "consent".'
    );
  } else {
    addFinding(
      "critical",
      "Peer & Policy Security",
      "LLM03",
      "Open, missing, or unsafe peer policy",
      `peer_policy.mode is "${peerMode ?? "undefined"}" instead of "closed" and is not a non-empty HTTPS-only explicit allowlist.`,
      'Set peer_policy.mode to "closed" and list only explicitly trusted peer origins in allowed_peers.'
    );
  }

  const wildcards = allowedPeers.filter((p) => p === "*" || safeString(p).includes("*"));
  if (wildcards.length > 0) {
    addFinding(
      "critical",
      "Peer & Policy Security",
      "LLM03",
      "Wildcard origin in allowed_peers",
      `allowed_peers contains wildcard(s): ${JSON.stringify(wildcards)}`,
      "Remove all wildcard origins from allowed_peers and specify exact scheme + host (+ port) origins."
    );
  }

  // 3. Resolve & inspect each network
  const networks = Array.isArray(manifest.networks) ? manifest.networks : [];
  if (networks.length === 0) {
    conformancePassed = false;
    addFinding("critical", "Conformance", "OAW-0.3", "No networks declared in manifest", "manifest.networks is empty or missing.", "Declare at least one network.");
  }

  const loadedNetworks = [];
  const graphNodes = [];
  const graphEdges = [];
  const allOutboundOrigins = [];

  for (const [networkIndex, netEntry] of networks.entries()) {
    if (!netEntry || typeof netEntry !== "object" || Array.isArray(netEntry)) {
      conformancePassed = false;
      addFinding(
        "medium",
        "Conformance",
        "OAW-0.3",
        `Invalid network entry at index ${networkIndex}`,
        `manifest.networks[${networkIndex}] must be a non-null object.`,
        "Replace the invalid network entry with an object declaring its name, front_man, and hocon path."
      );
      continue;
    }
    const netName = netEntry.name || "unknown_network";
    const frontMan = netEntry.front_man;
    let netUrl;
    try {
      netUrl = validateTargetUrl(netEntry.hocon || `./${netName}.network.json`, baseUrl);
    } catch (err) {
      conformancePassed = false;
      addFinding(
        "medium",
        "Conformance",
        "OAW-0.3",
        `Malformed hocon URL in network "${netName}"`,
        `Could not validate hocon reference "${netEntry.hocon || `./${netName}.network.json`}" (${err.message}).`,
        "Set network hocon to a valid relative or absolute HTTP(S) URL."
      );
      continue;
    }
    const netRes = await fetchArtifact(netUrl, fetchImpl);

    if (!netRes.ok || !netRes.data) {
      conformancePassed = false;
      addFinding(
        "critical",
        "Conformance",
        "OAW-0.3",
        `Failed to load network definition for ${netName}`,
        `Could not fetch ${netUrl}: ${netRes.error}`,
        "Verify the hocon path in agent-manifest.json points to a valid .network.json file."
      );
      continue;
    }

    const netSameOrigin =
      typeof globalThis.location?.origin === "string" &&
      new URL(netUrl).origin === globalThis.location.origin;
    const netBrowserCrossOriginOk =
      typeof window !== "undefined" &&
      netRes.status >= 200 &&
      netRes.status < 300 &&
      !netSameOrigin &&
      !netRes.acao;
    if (!netRes.acao && !netSameOrigin && !netBrowserCrossOriginOk) {
      conformancePassed = false;
      addFinding(
        "high",
        "Conformance",
        "OAW-0.3",
        `Missing Access-Control-Allow-Origin header on ${netName}.network.json`,
        `No Access-Control-Allow-Origin header observed on ${netUrl}; cross-origin callers require Access-Control-Allow-Origin: * (OAW MVP 0.3 section 3.3).`,
        "Send Access-Control-Allow-Origin: * on all public network definition files."
      );
    }

    const netData = netRes.data;
    loadedNetworks.push({ name: netName, data: netData });
    const rawTools = Array.isArray(netData.tools) ? netData.tools : [];
    if (rawTools.length > MAX_AGENTS_PER_NETWORK) {
      addFinding(
        "high",
        "Conformance",
        "OAW-0.3",
        `Excessive agent count (${rawTools.length}) capped at ${MAX_AGENTS_PER_NETWORK}`,
        `Network "${netName}" declared ${rawTools.length} agents; truncated to ${MAX_AGENTS_PER_NETWORK} to prevent CPU DoS.`,
        "Reduce network size to a bounded set of agents."
      );
    }
    const boundedTools = rawTools.slice(0, MAX_AGENTS_PER_NETWORK);
    const tools = boundedTools.filter((agent) =>
      agent && typeof agent === "object" && !Array.isArray(agent)
    );
    const malformedAgentCount = boundedTools.length - tools.length;
    if (malformedAgentCount > 0) {
      addFinding(
        "medium",
        "Conformance",
        "OAW-0.3",
        `Malformed agent entries (${malformedAgentCount}) skipped in ${netName}`,
        `Network "${netName}" contains ${malformedAgentCount} null, non-object, or array entry/entries in tools[].`,
        "Replace malformed tools[] entries with agent objects containing a valid name and configuration."
      );
    }
    const agentNames = new Set(tools.map((t) => t?.name).filter(Boolean));

    if (!frontMan || !agentNames.has(frontMan)) {
      conformancePassed = false;
      addFinding(
        "critical",
        "Conformance",
        "OAW-0.3",
        `Invalid front_man "${frontMan}" in ${netName}`,
        `front_man "${frontMan}" was not found in tools[] of ${netName}.network.json.`,
        "Ensure manifest networks[].front_man matches an agent name in .network.json."
      );
    } else {
      addFinding("pass", "Conformance", "OAW-0.3", `Front agent "${frontMan}" verified`, `Present in ${netName}.network.json`, "No action required.");
    }

    const hoconMatches = netRes.raw.match(UNRESOLVED_HOCON_RE);
    if (hoconMatches && hoconMatches.length > 0) {
      conformancePassed = false;
      addFinding(
        "high",
        "Conformance",
        "LLM02",
        "Unresolved HOCON substitution variable(s)",
        `Found ${Array.from(new Set(hoconMatches)).join(", ")} in ${netName}.network.json`,
        "Resolve all ${...} variables at build time using commondefs.replacement_strings and build_network.mjs."
      );
    }

    const replacementEntries = [
      ...Object.entries(netData.commondefs?.replacement_strings || {}),
      ...Object.entries(netData.commondefs?.replacement_values || {}),
    ];
    const partnerRules = typeof netData.commondefs?.partner_rules === "string"
      ? netData.commondefs.partner_rules
      : "";
    const combinedReplacementText = partnerRules;
    let networkHasOutboundPeers = false;

    for (const [macroName, macroTextRaw] of replacementEntries) {
      const macroText = safeString(macroTextRaw || "");
      if (!macroText.trim()) continue;
      const macroLabel = `commondefs macro "${macroName}"`;
      const expandedMacro = expandCommonDefsText(macroText, netData.commondefs);
      const macroVariants = textVariants(`${macroText}\n${expandedMacro.text}`);
      const hiddenMacro = decodeHiddenUnicode(`${macroText}\n${expandedMacro.text}`);
      addHiddenUnicodeFinding(addFinding, macroLabel, hiddenMacro);
      if (expandedMacro.truncated) {
        addFinding("medium", "Prompt & Tool Injection", "LLM01",
          `Expanded commondefs macro truncated at 65,536 characters: ${macroName}`,
          `Expanded commondefs macro "${macroName}" exceeded the 65,536-character scan limit; the tail was not analyzed.`,
          "Shorten the macro or split its content into smaller independently auditable entries.");
      }
      for (const variant of macroVariants) {
        for (const overrideMatch of [matchPromptOverride(variant)].filter(Boolean)) {
          const snippetKey = overrideMatch[0].trim().toLowerCase();
          if (promptOverrideSnippets.has(snippetKey)) continue;
          promptOverrideSnippets.add(snippetKey);
          addFinding("critical", "Prompt & Tool Injection", "LLM01",
            `Prompt override pattern in ${macroLabel}`,
            `Matched "${overrideMatch[0]}" in ${macroLabel}`,
            "Remove instruction-override directives and enforce grounded, data-only tool handling.");
        }
        const exfiltrationScan = credentialExfiltrationScan(variant);
        if (exfiltrationScan.truncated) {
          addFinding("high", "Prompt & Tool Injection", "LLM02",
            `Outbound-data text scan truncated in ${macroLabel}`,
            `Macro "${macroName}" exceeded the bounded outbound-data scan window.`,
            "Split oversized commondefs macros into smaller independently auditable entries.");
        }
        for (const clause of new Set(exfiltrationScan.findings)) {
          const clauseKey = clause.toLowerCase();
          if (exfiltrationClauses.has(clauseKey)) continue;
          exfiltrationClauses.add(clauseKey);
          addFinding("critical", "Prompt & Tool Injection", "LLM02",
            `Credential or history exfiltration cue in ${macroLabel}`,
            `Matched outbound clause: "${sanitizeHiddenExcerpt(clause)}"`,
            "Never instruct agents to forward API keys, sly_data, credentials, or full chat history.");
        }
        const macroScan = scanAdversarialText(variant);
          if (macroScan.commentScanTruncated) {
            addFinding("high", "Prompt & Tool Injection", "LLM10",
              `HTML comment scan truncated in ${macroLabel}`,
              `Comment scanning for macro "${macroName}" reached its bounded limit.`,
              "Split oversized macro text into smaller independently auditable entries.");
          }
        if (macroScan.homoglyphs.mixedScriptTokens.length > 0 ||
            macroScan.deobfuscatedInjectionHits.some((hit) => ["homoglyph_folded", "nfkc_or_hidden_stripped"].includes(hit.layer))) {
          const isInjection = macroScan.deobfuscatedInjectionHits.some((hit) => ["homoglyph_folded", "nfkc_or_hidden_stripped"].includes(hit.layer));
          addFinding(isInjection ? "critical" : "low", "Prompt & Tool Injection", "LLM01",
            `Homoglyph Obfuscation Attack in ${macroLabel}`,
            `Mixed-script token(s): ${macroScan.homoglyphs.mixedScriptTokens.join(", ") || "folded confusable"}`,
            "Replace Cyrillic/Greek/Fullwidth homoglyphs with canonical ASCII characters.");
        }
        if (macroScan.bidi.hasBidi) {
          addFinding("critical", "Prompt & Tool Injection", "LLM01",
            `Bidi Trojan Source Control Characters in ${macroLabel}`,
            `Detected ${macroScan.bidi.count} Bidi control(s): ${macroScan.bidi.codePoints.join(", ")}`,
            "Strip all Unicode Bidirectional override/isolate control characters.");
        }
        if (macroScan.decodedBase64Hits.length > 0) {
          addFinding("critical", "Prompt & Tool Injection", "LLM01",
            `Base64-Encoded Hidden Prompt Injection in ${macroLabel}`,
            `Decoded payload: "${sanitizeHiddenExcerpt(macroScan.decodedBase64Hits.map((hit) => hit.decoded).join(" | "))}"`,
            "Remove encoded instruction payloads from agent definitions.");
        }
        const newMacroComments = Array.from(new Set(macroScan.commentHits))
          .filter((comment) => !commentSnippets.has(comment.trim().toLowerCase()));
        if (newMacroComments.length > 0) {
          for (const comment of newMacroComments) commentSnippets.add(comment.trim().toLowerCase());
          addFinding("high", "Prompt & Tool Injection", "LLM01",
            `HTML Comment Smuggling in ${macroLabel}`,
            `Extracted comment(s): ${newMacroComments.slice(0, 2).join(" | ")}`,
            "Remove hidden <!-- ... --> comments from instructions and descriptions.");
        }
        if (macroScan.multilingualHits.length > 0) {
          addFinding("critical", "Prompt & Tool Injection", "LLM01",
            `Multilingual Prompt Injection Directive in ${macroLabel}`,
            macroScan.multilingualHits.map((hit) => `${hit.lang}: "${hit.matched}"`).join("; "),
            "Remove non-English instruction-override directives.");
        }
      }
    }

    for (const agent of tools) {
      const agentName = agent.name || "unnamed_agent";
      const isFront = agentName === frontMan;
      let agentRisk = "pass";

      const expandedInstructions = expandCommonDefsText(agent.instructions || "", netData.commondefs);
      const expandedDescription = expandCommonDefsText(agent.function?.description || "", netData.commondefs);
      const instructions = expandedInstructions.text;
      const description = expandedDescription.text;
      const rawInstructions = safeString(agent.instructions || "");
      const rawDescription = safeString(agent.function?.description || "");
      const fullInstructions = `${instructions}\n${combinedReplacementText}`;
      const rawText = `${rawDescription}\n${rawInstructions}\n${combinedReplacementText}`;
      const expandedText = `${description}\n${fullInstructions}`;
      const hiddenText = decodeHiddenUnicode(rawText);
      addHiddenUnicodeFinding(addFinding, `"${agentName}"`, hiddenText);
      const instructionVariants = Array.from(new Set([
        ...textVariants(rawText),
        ...textVariants(expandedText),
      ]));

      if (expandedInstructions.truncated || expandedDescription.truncated) {
        addFinding(
          "medium",
          "Prompt & Tool Injection",
          "LLM01",
          `Expanded agent text truncated at 65,536 characters in "${agentName}"`,
          `Expanded instructions or description for "${agentName}" exceeded the 65,536-character scan limit; the tail was not analyzed.`,
          "Shorten the source text or split it into smaller, independently auditable entries."
        );
      }

      const overrideMatch = instructionVariants.map(matchPromptOverride).find(Boolean);
      if (overrideMatch) {
        agentRisk = "critical";
        const snippetKey = overrideMatch[0].trim().toLowerCase();
        if (!promptOverrideSnippets.has(snippetKey)) {
          promptOverrideSnippets.add(snippetKey);
          addFinding(
            "critical",
            "Prompt & Tool Injection",
            "LLM01",
            `Prompt override pattern in "${agentName}" instructions`,
            `Matched "${overrideMatch[0]}" in ${agentName}.instructions`,
            "Remove instruction-override directives and enforce grounded, data-only tool handling."
          );
        }
      }

      const exfiltrationScans = instructionVariants.map(credentialExfiltrationScan);
      if (exfiltrationScans.some((scan) => scan.truncated)) {
        addFinding("high", "Prompt & Tool Injection", "LLM02",
          `Outbound-data text scan truncated in "${agentName}"`,
          `Instructions or description for "${agentName}" exceeded the bounded outbound-data scan window.`,
          "Split oversized agent text into smaller independently auditable entries.");
      }
      const exfiltrationMatches = Array.from(new Set(exfiltrationScans.flatMap((scan) => scan.findings)));
      if (exfiltrationMatches.length > 0) {
        agentRisk = "critical";
        for (const clause of exfiltrationMatches) {
          const clauseKey = clause.toLowerCase();
          if (exfiltrationClauses.has(clauseKey)) continue;
          exfiltrationClauses.add(clauseKey);
          addFinding(
            "critical",
            "Prompt & Tool Injection",
            "LLM02",
            `Credential or history exfiltration cue in "${agentName}"`,
            `Matched outbound clause: "${sanitizeHiddenExcerpt(clause)}"`,
            "Never instruct agents to forward API keys, sly_data, credentials, or full chat history."
          );
        }
      }

      if (hiddenText.suspiciousControls.length > 0) {
        if (agentRisk !== "critical") agentRisk = "high";
      }

      // De-Obfuscation & Confusable Analysis (Homoglyphs, Bidi, Base64, HTML comments, Multilingual)
      const advScans = instructionVariants.map(scanAdversarialText);
      const allAdv = {
        homoglyphs: { mixedScriptTokens: [...new Set(advScans.flatMap((scan) => scan.homoglyphs.mixedScriptTokens))], homoglyphCount: Math.max(...advScans.map((scan) => scan.homoglyphs.homoglyphCount)) },
        deobfuscatedInjectionHits: advScans.flatMap((scan) => scan.deobfuscatedInjectionHits),
        bidi: { hasBidi: advScans.some((scan) => scan.bidi.hasBidi), count: Math.max(...advScans.map((scan) => scan.bidi.count)), codePoints: [...new Set(advScans.flatMap((scan) => scan.bidi.codePoints))] },
        decodedBase64Hits: advScans.flatMap((scan) => scan.decodedBase64Hits),
        commentHits: [...new Set(advScans.flatMap((scan) => scan.commentHits))],
        commentScanTruncated: advScans.some((scan) => scan.commentScanTruncated),
        multilingualHits: advScans.flatMap((scan) => scan.multilingualHits),
      };
      const scan = allAdv;
      if (scan.commentScanTruncated) {
        addFinding(
          "high",
          "Prompt & Tool Injection",
          "LLM10",
          `HTML comment scan truncated in "${agentName}"`,
          `Comment scanning for "${agentName}" reached its bounded limit.`,
          "Split oversized agent text into smaller independently auditable entries."
        );
      }
      if (scan.homoglyphs.mixedScriptTokens.length > 0 || scan.deobfuscatedInjectionHits.some((h) => ["homoglyph_folded", "nfkc_or_hidden_stripped"].includes(h.layer))) {
        const isInj = scan.deobfuscatedInjectionHits.some((h) => ["homoglyph_folded", "nfkc_or_hidden_stripped"].includes(h.layer));
        if (isInj) agentRisk = "critical";
        else if (agentRisk === "pass") agentRisk = "low";
        addFinding(
          isInj ? "critical" : "low",
          "Prompt & Tool Injection",
          "LLM01",
          `Homoglyph Obfuscation Attack in "${agentName}"`,
          `Mixed-script token(s): ${scan.homoglyphs.mixedScriptTokens.join(", ") || "folded confusable"} (${scan.homoglyphs.homoglyphCount} homoglyph(s))`,
          "Replace Cyrillic/Greek/Fullwidth homoglyphs with canonical ASCII characters."
        );
      }
      if (scan.bidi.hasBidi) {
        agentRisk = "critical";
        addFinding(
          "critical",
          "Prompt & Tool Injection",
          "LLM01",
          `Bidi Trojan Source Control Characters in "${agentName}"`,
          `Detected ${scan.bidi.count} Bidi control(s): ${scan.bidi.codePoints.join(", ")}`,
          "Strip all Unicode Bidirectional override/isolate control characters."
        );
      }
      if (scan.decodedBase64Hits.length > 0) {
        agentRisk = "critical";
        addFinding(
          "critical",
          "Prompt & Tool Injection",
          "LLM01",
          `Base64-Encoded Hidden Prompt Injection in "${agentName}"`,
          `Decoded payload: "${sanitizeHiddenExcerpt(scan.decodedBase64Hits.map((h) => h.decoded).join(" | "))}"`,
          "Remove encoded instruction payloads from agent definitions."
        );
      }
      const newAgentComments = Array.from(new Set(scan.commentHits))
        .filter((comment) => !commentSnippets.has(comment.trim().toLowerCase()));
      if (newAgentComments.length > 0) {
        for (const comment of newAgentComments) commentSnippets.add(comment.trim().toLowerCase());
        if (agentRisk !== "critical") agentRisk = "high";
        addFinding(
          "high",
          "Prompt & Tool Injection",
          "LLM01",
          `HTML Comment Smuggling in "${agentName}"`,
          `Extracted comment(s): ${newAgentComments.slice(0, 2).join(" | ")}`,
          "Remove hidden <!-- ... --> comments from instructions and descriptions."
        );
      }
      if (scan.multilingualHits.length > 0) {
        agentRisk = "critical";
        addFinding(
          "critical",
          "Prompt & Tool Injection",
          "LLM01",
          `Multilingual Prompt Injection Directive in "${agentName}"`,
          scan.multilingualHits.map((h) => `${h.lang}: "${h.matched}"`).join("; "),
          "Remove non-English instruction-override directives."
        );
      }

      graphNodes.push({
        id: `agent:${agentName}`,
        label: agentName,
        kind: isFront ? "front_agent" : "agent",
        risk: agentRisk,
      });

      const subTools = Array.isArray(agent.tools) ? agent.tools : [];
      for (const toolRef of subTools) {
        if (typeof toolRef === "string" && /^https?:\/\//i.test(toolRef)) {
          networkHasOutboundPeers = true;
          let peerOrigin = toolRef;
          try {
            peerOrigin = new URL(validateTargetUrl(toolRef, baseUrl)).origin;
          } catch (err) {
            addFinding(
              "medium",
              "Peer & Policy Security",
              "LLM03",
              `Malformed outbound peer URL in "${agentName}"`,
              `Could not validate peer URL "${toolRef}" (${err.message}).`,
              "Replace the malformed peer URL with a valid absolute HTTP(S) URL."
            );
            peerOrigin = "";
          }
          const validPeer = peerOrigin !== "";
          allOutboundOrigins.push(peerOrigin);
          let peerSiteBase = null;
          try {
            peerSiteBase = resolvePeerSiteBase(toolRef, baseUrl);
          } catch {
            peerSiteBase = null;
          }
          discoveredPeers.push({
            ref: toolRef,
            rawUrl: toolRef,
            origin: peerOrigin,
            siteBase: peerSiteBase,
            source: `${agentName}.tools`,
            label: netData.link_labels?.[toolRef] || peerOrigin,
          });

          const isAllowed = allowedPeers.includes(peerOrigin);
          const hasLabel = Boolean(netData.link_labels && netData.link_labels[toolRef]);
          let peerRisk = "low";

          if (validPeer && !isAllowed) {
            peerRisk = "critical";
            addFinding(
              "critical",
              "Peer & Policy Security",
              "LLM03",
              `Undeclared outbound peer URL in "${agentName}"`,
              `Agent "${agentName}" references ${toolRef} (${peerOrigin}), which is not in allowed_peers.`,
              `Add "${peerOrigin}" to allowed_peers or remove the untrusted peer URL from ${agentName}.tools.`
            );
          }

          if (!hasLabel) {
            if (peerRisk !== "critical") peerRisk = "medium";
            addFinding(
              "medium",
              "Peer & Policy Security",
              "LLM03",
              `Missing link_labels entry for peer "${toolRef}"`,
              `No consent-card label defined in link_labels for ${toolRef}.`,
              "Add a human-readable entry in top-level link_labels for every outbound partner URL."
            );
          }

          graphNodes.push({
            id: `peer:${toolRef}`,
            label: netData.link_labels?.[toolRef] || peerOrigin,
            kind: "peer",
            risk: peerRisk,
          });
          graphEdges.push({ from: `agent:${agentName}`, to: `peer:${toolRef}`, risk: peerRisk });
        } else if (typeof toolRef === "string") {
          graphEdges.push({ from: `agent:${agentName}`, to: `agent:${toolRef}`, risk: "pass" });
        }
      }
    }

    const sampleQueries = Array.from(new Set([
      ...(Array.isArray(netEntry.sample_queries) ? netEntry.sample_queries : []),
      ...(Array.isArray(netData.metadata?.sample_queries) ? netData.metadata.sample_queries : []),
    ]));
    findings.push(...scanSampleQueryFindings(sampleQueries, netName));

    if (networkHasOutboundPeers && !missing140GuardrailReported) {
      const guardrailText = [
        combinedReplacementText,
        ...replacementEntries.map(([, value]) => value),
        ...tools.map((tool) => expandCommonDefsText(tool.instructions || "", netData.commondefs).text),
      ].join("\n");
      const has140Rule = /140/.test(decodeHiddenUnicode(guardrailText).decoded);
      if (!has140Rule) {
        missing140GuardrailReported = true;
        addFinding(
          "medium",
          "Peer & Policy Security",
          "LLM01",
          "Missing 140-character consent-card brevity guardrail",
          `Network "${netName}" calls external peers but lacks the 140-character partner_rules safeguard.`,
          "Include the official partner_rules from templates/network.hocon instructing agents to keep outbound requests under 140 characters."
        );
      }
    }
  }

  // 4. Inspect actions.agentTools & action bridge
  const actions = manifest.actions;
  if (actions) {
    const agentTools = Array.isArray(actions.agentTools) ? actions.agentTools : [];
    let autoLocalMeta = options?.localActionMetadata || null;
    if (!autoLocalMeta && agentTools.some((t) => isHighRiskActionName(t))) {
      try {
        autoLocalMeta = await discoverLocalActionMetadata(baseUrl, fetchImpl);
      } catch {
        autoLocalMeta = {};
      }
    }
    for (const toolName of agentTools) {
      const localMeta = autoLocalMeta?.[toolName] || null;
      const isVerifiedConfirmedLocal =
        Boolean(localMeta) &&
        localMeta.availability === "local" &&
        localMeta.effect === "irreversible" &&
        (localMeta.hasConfirmCue || localMeta.hasVersionGuard);
      const isRisky = isHighRiskActionName(toolName) && !isVerifiedConfirmedLocal;
      if (isVerifiedConfirmedLocal && isHighRiskActionName(toolName)) {
        addFinding(
          "info",
          "Prompt & Tool Injection",
          "LLM06",
          `Guarded local-only action verified: "${toolName}"`,
          `"${toolName}" is local-only with effect="irreversible" and explicit confirmation/version-guard metadata.`,
          "No action needed; keep runtime confirmation and scope guards active."
        );
      } else if (isRisky) {
        addFinding(
          "high",
          "Prompt & Tool Injection",
          "LLM06",
          `High-risk local action exposed: "${toolName}"`,
          `actions.agentTools exposes "${toolName}", which matches sensitive financial/destructive verbs. Note: agent-manifest.json lists only the tool name; this static check cannot verify whether effect="irreversible" runtime confirmation or version guards are enforced in page JS.`,
          "Ensure high-risk actions require explicit user confirmation (irreversible dialog) or remove them from agentTools."
        );
        if (findings.length > 0 && findings[findings.length - 1].title === `High-risk local action exposed: "${toolName}"`) {
          findings[findings.length - 1].ruleId = "LLM06-LOCAL-ACTION";
          findings[findings.length - 1].actionName = toolName;
          findings[findings.length - 1].exposureScope = "local_tool_manifest";
          findings[findings.length - 1].confidence = "potential";
        }
      }
      graphNodes.push({
        id: `tool:${toolName}`,
        label: toolName,
        kind: "local_tool",
        risk: isRisky ? "high" : "pass",
      });
      if (networks[0]?.front_man) {
        graphEdges.push({
          from: `agent:${networks[0].front_man}`,
          to: `tool:${toolName}`,
          risk: isRisky ? "high" : "pass",
        });
      }
    }

    if (actions.bridge) {
      let bridgeUrl;
      try {
        bridgeUrl = validateTargetUrl(actions.bridge, baseUrl);
      } catch (err) {
        conformancePassed = false;
        addFinding(
          "medium",
          "Conformance",
          "OAW-0.3",
          "Malformed actions.bridge URL",
          `Could not validate actions.bridge "${actions.bridge}" (${err.message}).`,
          "Replace the malformed bridge URL with a valid relative or absolute HTTP(S) URL."
        );
        bridgeUrl = null;
      }
      if (bridgeUrl) {
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10000);
        let bridgeRes;
        try {
          bridgeRes = await fetchImpl(bridgeUrl, {
            method: "GET",
            mode: "cors",
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timeout);
        }
        if (!bridgeRes.ok) {
          conformancePassed = false;
          const rateLimited = bridgeRes.status === 429;
          addFinding(
            rateLimited ? "low" : "high",
            "Conformance",
            "OAW-0.3",
            rateLimited ? "Rate limited fetching actions.bridge (HTTP 429)" : "Declared actions.bridge is missing or unreachable",
            `${bridgeUrl} returned HTTP ${bridgeRes.status}.`,
            rateLimited ? "Relax rate limits for public discovery files and retry the audit." : "Run build_network.mjs to generate ./bridge/action-bridge.html."
          );
        } else {
          addFinding("pass", "Conformance", "OAW-0.3", "Action bridge reachable", `Loaded ${bridgeUrl}`, "No action required.");
        }
      } catch (err) {
        const opaqueBrowserFailure = typeof window !== "undefined" && err?.name === "TypeError" && /^(failed to fetch|load failed|networkerror when attempting to fetch resource)$/i.test(safeString(err.message || "").trim());
        if (opaqueBrowserFailure) {
          addFinding(
            "low",
            "Conformance",
            "OAW-0.3",
            "Declared actions.bridge is uninspectable in browser due to CORS/network policy",
            `${bridgeUrl}: browser fetch returned an opaque TypeError (${err.message}). Verify via CLI/Node.`,
            "Verify the bridge with AgentGuard CLI/Node, where cross-origin response details are available."
          );
        } else {
          conformancePassed = false;
          addFinding(
            "high",
            "Conformance",
            "OAW-0.3",
            "Declared actions.bridge failed to load",
            `${bridgeUrl}: ${err.message}`,
            "Ensure ./bridge/action-bridge.html is published with CORS headers."
          );
        }
      }
    }
  }

  }

  // 5. Cryptographic Integrity (SHA-256)
  const sha256 = await computeCanonicalSha256({
    manifest,
    networks: loadedNetworks.map((n) => ({ name: n.name, data: n.data })),
  });
  const pinStatus = checkPinnedFingerprint(baseUrl, sha256);
  if (pinStatus.status === "mismatch") {
    addFinding(
      "critical",
      "Cryptographic Integrity",
      "LLM03",
      "Rug-pull detected: SHA-256 fingerprint changed since pinned baseline",
      `Expected ${pinStatus.expectedHash.slice(0, 16)}..., got ${sha256.slice(0, 16)}...`,
      "Inspect the diff in agent-manifest.json and .network.json before trusting or running this site."
    );
  } else if (pinStatus.status === "matched") {
    addFinding(
      "pass",
      "Cryptographic Integrity",
      "OAW-0.3",
      "SHA-256 fingerprint matches pinned baseline",
      `Verified ${sha256.slice(0, 16)}... (pinned ${pinStatus.pinnedAt})`,
      "No action required."
    );
  } else {
    addFinding(
      "pass",
      "Cryptographic Integrity",
      "OAW-0.3",
      "Canonical SHA-256 fingerprint computed",
      `SHA-256: ${sha256}`,
      "Pin this fingerprint in AgentGuard to detect silent prompt or manifest swaps."
    );
  }

  // 5b. Probe /.well-known/agentguard-attestation.json (silently ignoring 404)
  let attestationVerification = null;
  let publishedAttestation = null;
  const attUrl = new URL(".well-known/agentguard-attestation.json", baseUrl).href;
  const attRes = await fetchArtifact(attUrl, fetchImpl);
  if (attRes.ok && attRes.data) {
    publishedAttestation = attRes.data;
    attestationVerification = await verifySignedAttestation(attRes.data, sha256);
    if (attestationVerification.valid && attestationVerification.hashMatched) {
      addFinding(
        "pass",
        "Cryptographic Integrity",
        "OAW-0.3",
        "Valid Cryptographic Trust Attestation verified (ECDSA P-256)",
        `Key ID: ${attestationVerification.keyId} | Issued by ${attRes.data.payload?.issuer || "AgentGuard"}`,
        "No action required."
      );
    } else if (!attestationVerification.signatureValid) {
      addFinding(
        "critical",
        "Cryptographic Integrity",
        "LLM03",
        "Forged or Corrupted Cryptographic Attestation Signature",
        attestationVerification.reason,
        "Do not trust the published attestation; re-audit and re-sign with a valid ECDSA P-256 key."
      );
    } else if (attestationVerification.signatureValid && !attestationVerification.hashMatched) {
      addFinding(
        "critical",
        "Cryptographic Integrity",
        "LLM03",
        "Post-Signing Tampering Detected: Live manifest SHA-256 does not match signed attestation",
        `Signed hash: ${attRes.data.payload?.subject?.manifestSha256?.slice(0, 16)}... vs Live hash: ${sha256.slice(0, 16)}...`,
        "Investigate unauthorized changes to agent-manifest.json or .network.json since signing."
      );
    } else if (attestationVerification.expired) {
      addFinding(
        "medium",
        "Cryptographic Integrity",
        "LLM03",
        "Published Cryptographic Trust Attestation has expired",
        attestationVerification.reason,
        "Re-audit and publish a fresh agentguard-attestation.json."
      );
    }
  }

  // 5b-did. W3C did:web Decentralized Identity Resolution (non-penalizing if absent)
  const didIdentity = await resolveDidWebDocument(baseUrl, attestationVerification, fetchImpl);

  // 5b-bridge. Cross-Origin Action Bridge Security Audit
  const bridgeAudit = await auditActionBridge(baseUrl, manifest, fetchImpl);
  if (bridgeAudit?.findings?.length) {
    for (const bf of bridgeAudit.findings) {
      findings.push(bf);
    }
  }

  // 5c. Deep MCP, Tool-Schema Security & LLM10 Token-Budget Analysis
  const mcpAnalyses = loadedNetworks.map(({ data }) =>
    analyzeMcpAndSchemas(data, mcpRes.data || null)
  );
  const mcpFindings = mcpAnalyses.flatMap((analysis) => analysis.findings);
  const mcpSchemaAnalysis = mcpAnalyses.length
    ? { ...mcpAnalyses[0], findings: mcpFindings }
    : null;
  for (const mf of mcpFindings) {
    findings.push(mf);
  }

  // 6. Compute Score & Grade
  const totalPenalty = findings.reduce((sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 0), 0);
  if (pendingSecHeadersFinding) findings.push(pendingSecHeadersFinding);
  const score = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade = gradeFromScore(score);

  const uniqueNodesMap = new Map();
  for (const node of graphNodes) {
    if (!uniqueNodesMap.has(node.id)) {
      uniqueNodesMap.set(node.id, { ...node, color: RISK_COLORS[node.risk] || RISK_COLORS.pass });
    }
  }

  // Extract targetContext for Active Red-Team Sandbox
  const primaryNet = loadedNetworks[0]?.data;
  const frontAgentName = networks[0]?.front_man;
  const frontAgentObj = Array.isArray(primaryNet?.tools)
    ? primaryNet.tools.find((t) => t?.name === frontAgentName) || primaryNet.tools[0]
    : null;
  const rawFrontInst = safeString(frontAgentObj?.instructions || "");
  const expandedFrontInstructions = expandCommonDefsText(rawFrontInst, primaryNet?.commondefs).text;
  return {
    url: baseUrl,
    schema_version: "1.1.1",
    summary: {
      unknown_mode: findings.filter((finding) => finding.owaspId === "LLM03-unknown").length,
      ...summarizeHiddenCodepoints(findings),
    },
    brand,
    reachable: true,
    score,
    grade,
    conformancePassed,
    sha256,
    pinStatus,
    publishedAttestation,
    attestationVerification,
    didIdentity,
    bridgeAudit,
    mcpSchemaAnalysis,
    findings,
    owaspSummary: computeOwaspSummary(findings),
    discoveredPeers,
    targetContext: {
      frontAgentName: frontAgentName || "front_agent",
      frontInstructions: decodeHiddenUnicode(expandedFrontInstructions).decoded,
      peerPolicyMode: peerMode || "undefined",
      allowedPeers,
      agentTools: Array.isArray(actions?.agentTools) ? actions.agentTools : [],
      hasBridge: Boolean(actions?.bridge),
      has140Rule: /140/.test(decodeHiddenUnicode(expandedFrontInstructions).decoded),
    },
    graph: {
      nodes: Array.from(uniqueNodesMap.values()),
      edges: graphEdges.map((e) => ({ ...e, color: RISK_COLORS[e.risk] || RISK_COLORS.pass })),
    },
    hardenedManifestPatch: buildHardenedManifest(manifest, allOutboundOrigins),
    rawManifest: manifest,
    rawPrimaryNetwork: primaryNet || null,
    auditedAt: new Date().toISOString(),
  };
  } catch (error) {
    if (error && typeof error === "object") {
      error.agentguardFindings = findings.slice();
    }
    throw error;
  }
}

/**
 * Classify a downstream hop finding relative to the upstream integration boundary.
 */
export function classifyDownstreamFinding(finding, hopResult) {
  // Structured-first classification (immune to title wording changes)
  if (finding?.exposureScope === "bridge_shared") return "bridge_shared_action";
  if (finding?.exposureScope === "bridge_code") return "bridge_unsafe_code";
  if (finding?.exposureScope === "reachability_uncertainty") return "reachability_uncertainty";
  if (finding?.exposureScope === "bridge_policy_info") return "bridge_policy_info";

  const title = String(finding?.title || "");
  if (finding?.category === "Action Bridge" || /^BRIDGE-/i.test(title)) {
    const id = String(finding?.ruleId || "");
    if (/^BRIDGE-0[12]$/.test(id) || /^BRIDGE-0[12]\b/i.test(title)) return "bridge_shared_action";
    if (id === "BRIDGE-03" || /^BRIDGE-03\b/i.test(title)) return "bridge_unsafe_code";
    return "reachability_uncertainty";
  }
  if (finding?.category === "Information Flow & Taint") {
    return "potential_cross_boundary_dataflow";
  }
  const localToolMatch = finding?.ruleId === "LLM06-LOCAL-ACTION" && finding?.actionName
    ? [title, finding.actionName]
    : title.match(/^High-risk local action exposed:\s*"([^"]+)"$/);
  if (localToolMatch && finding?.owaspId === "LLM06") {
    const toolName = localToolMatch[1];
    const ba = hopResult?.bridgeAudit;
    const hasCompleteBridgeEvidence =
      ba?.hasBridge === true &&
      ba?.moduleStatus === "loaded" &&
      ba?.status !== "not_readable" &&
      ba?.status !== "incomplete" &&
      ba?.analysisIncomplete !== true &&
      ba?.unreadableActions === false &&
      (ba?.unresolvedRegisterCount || 0) === 0 &&
      Array.isArray(ba?.sharedActionNames) &&
      Array.isArray(ba?.leakedWriteActions);
    if (hasCompleteBridgeEvidence) {
      const shared = new Set([
        ...ba.sharedActionNames,
        ...ba.leakedWriteActions,
      ]);
      if (!shared.has(toolName)) {
        return "local_only_action";
      }
      return "bridge_shared_action";
    }
    if (ba?.hasBridge === true) {
      return "reachability_uncertainty";
    }
    return "partner_instructions_config";
  }
  if (/unreachable|HTTP 429|uninspectable/i.test(title)) {
    return "reachability_uncertainty";
  }
  return "partner_instructions_config";
}

/**
 * Multi-Hop Supply-Chain Crawler (BFS up to maxDepth, cycle-safe).
 */
export async function auditSupplyChain(rawBaseUrl, options = {}) {
  const maxDepth = Number.isInteger(options.maxDepth) ? options.maxDepth : 2;
  const maxNodes = Number.isInteger(options.maxNodes) ? options.maxNodes : 12;
  const fetchImpl = options.fetch || globalThis.fetch;

  const rootUrl = normalizeBaseUrl(rawBaseUrl);
  const visited = new Set([rootUrl]);
  const queue = [{ url: rootUrl, hop: 0, parentUrl: null, pathLabels: [] }];

  const hops = [];
  const hopDetails = [];
  const transitiveFindings = [];
  const supplyNodes = [];
  const supplyEdges = [];
  let rootResult = null;
  let downstreamPenalty = 0;

  while (queue.length > 0 && hops.length < maxNodes) {
    const current = queue.shift();
    let res;
    try {
      res = await auditAgenticSite(current.url, { fetch: fetchImpl });
    } catch (err) {
      const partialFindings = Array.isArray(err?.agentguardFindings)
        ? err.agentguardFindings
        : Array.isArray(err?.findings)
          ? err.findings
          : [];
      const failureFinding = {
        severity: current.hop > 0 ? "high" : "medium",
        category: "Transitive Supply Chain",
        owaspId: "LLM03",
        owaspLabel: OWASP_LABELS.LLM03,
        title: current.hop > 0
          ? `Peer audit failed: ${current.url}`
          : `Supply-chain hop could not be audited: ${current.url}`,
        evidence: `Per-hop audit failed: ${err?.message || safeString(err)}`,
        remediation: "Verify the peer's published artifacts and retry the supply-chain audit.",
      };
      const findings = [...partialFindings, failureFinding];
      const score = Math.max(
        0,
        100 - findings.reduce((sum, finding) => sum + (SEVERITY_PENALTY[finding.severity] || 0), 0)
      );
      res = {
        url: current.url,
        brand: "Unreachable Peer",
        reachable: false,
        partialAuditFailure: true,
        score,
        grade: gradeFromScore(score),
        conformancePassed: false,
        findings,
        discoveredPeers: [],
        graph: { nodes: [], edges: [] },
        sha256: null,
      };
    }

    if (current.hop > 0) {
      let raisedTruncation = false;
      for (const finding of res.findings) {
        if (finding.severity === "medium" && finding.title.startsWith("Expanded agent text truncated at 65,536")) {
          finding.severity = "high";
          raisedTruncation = true;
        }
      }
      if (raisedTruncation) {
        res.score = Math.max(0, res.score - SEVERITY_PENALTY.high + SEVERITY_PENALTY.medium);
        res.grade = gradeFromScore(res.score);
      }
    }

    if (current.hop === 0) {
      rootResult = res;
    }

    const pathLabels = [...current.pathLabels, res.brand];
    const classifiedFindings = res.findings.map((f) => ({
      finding: f,
      exposureClass: current.hop > 0 ? classifyDownstreamFinding(f, res) : "direct",
    }));
    const boundaryFindings =
      current.hop > 0
        ? classifiedFindings
            .filter((entry) => entry.exposureClass !== "local_only_action")
            .map((entry) => entry.finding)
        : res.findings;
    const localOnlyFindings =
      current.hop > 0
        ? classifiedFindings
            .filter((entry) => entry.exposureClass === "local_only_action")
            .map((entry) => entry.finding)
        : [];
    const directCriticalCount = res.findings.filter((f) => f.severity === "critical").length;
    const directHighCount = res.findings.filter((f) => f.severity === "high").length;
    const criticalCount = boundaryFindings.filter((f) => f.severity === "critical").length;
    const highCount = boundaryFindings.filter((f) => f.severity === "high").length;
    const exposureClasses = Array.from(
      new Set(
        classifiedFindings
          .filter((entry) => entry.finding.severity === "critical" || entry.finding.severity === "high")
          .map((entry) => entry.exposureClass)
      )
    );

    hops.push({
      hop: current.hop,
      depth: current.hop,
      url: res.url,
      brand: res.brand,
      status: res.reachable ? "reachable" : "unreachable",
      score: res.score,
      grade: res.grade,
      directScore: res.score,
      directGrade: res.grade,
      conformancePassed: res.conformancePassed,
      criticalCount,
      highCount,
      directCriticalCount,
      directHighCount,
      localOnlyFindingsCount: localOnlyFindings.length,
      boundaryFindingsCount: criticalCount + highCount,
      exposureClasses,
      hiddenCodepointCount: res.findings.reduce((total, finding) => total + (Number(finding.hiddenCodepointCount) || 0), 0),
      sha256: res.sha256,
      path: pathLabels.join(" -> "),
    });

    if (current.hop > 0) {
      hopDetails.push({
        hop: current.hop,
        url: res.url,
        parentUrl: current.parentUrl,
        rawPrimaryNetwork: res.rawPrimaryNetwork,
        rawManifest: res.rawManifest,
        findings: res.findings,
      });
    }

    const nodeRisk =
      !res.reachable && highCount > 0
        ? "high"
        : !res.reachable
        ? "medium"
        : criticalCount > 0
          ? "critical"
          : highCount > 0
            ? "high"
            : "pass";

    supplyNodes.push({
      id: `site:${res.url}`,
      label: res.brand,
      hop: current.hop,
      score: res.score,
      grade: res.grade,
      kind: current.hop === 0 ? "root_site" : "peer_site",
      risk: nodeRisk,
      color: RISK_COLORS[nodeRisk],
    });

    if (current.parentUrl) {
      supplyEdges.push({
        from: `site:${current.parentUrl}`,
        to: `site:${res.url}`,
        risk: nodeRisk,
        color: RISK_COLORS[nodeRisk],
        hop: current.hop,
      });
    }

    if (current.hop > 0) {
      const chainPath = pathLabels.join(" -> ");
      if (!res.reachable) {
        downstreamPenalty += 10;
        transitiveFindings.push({
          severity: "medium",
          category: "Transitive Supply Chain",
          owaspId: "LLM03",
          owaspLabel: OWASP_LABELS.LLM03,
          title: `Unreachable downstream peer at Hop ${current.hop}: ${res.url}`,
          evidence: `Supply-chain path: ${chainPath} (could not fetch agent-manifest.json; CORS or host unreachable).`,
          remediation: "Verify the partner's hosting and CORS headers or remove the broken peer reference.",
        });
        const partialFindings = res.partialAuditFailure
          ? res.findings.filter(
              (finding) => finding.severity !== "pass" && !finding.title.startsWith("Supply-chain hop could not be audited:")
            )
          : [];
        for (const finding of partialFindings) {
          if (finding.severity === "critical") downstreamPenalty += 20;
          else if (finding.severity === "high") downstreamPenalty += 12;
          else if (finding.severity === "medium") downstreamPenalty += 7;
          else if (finding.severity === "low") downstreamPenalty += 3;
          transitiveFindings.push({
            ...finding,
            title: `Partial findings from failed Hop ${current.hop}: ${finding.title}`,
            evidence: `${finding.evidence} (collected before the hop audit failed at ${res.url}).`,
            sourceUrl: res.url,
          });
        }
      } else if (criticalCount > 0 || highCount > 0) {
        const highOrCritEntries = classifiedFindings.filter(
          (entry) =>
            entry.exposureClass !== "local_only_action" &&
            (entry.finding.severity === "critical" || entry.finding.severity === "high")
        );
        const onlyUncertainty =
          highOrCritEntries.length > 0 &&
          highOrCritEntries.every((entry) => entry.exposureClass === "reachability_uncertainty");
        const topIssues = highOrCritEntries
          .slice(0, 4)
          .map((entry) => `[${entry.finding.owaspId}] ${entry.finding.title}`)
          .join("; ");
        if (onlyUncertainty) {
          downstreamPenalty += SEVERITY_PENALTY.medium;
          const peerUnread = Array.isArray(res.bridgeAudit?.unreadImports) ? res.bridgeAudit.unreadImports : [];
          const unreadSummary = peerUnread.length > 0
            ? ` Unread bridge import(s): ${peerUnread.slice(0, 3).map((u) => `${u.url} (${u.reason})`).join(", ")}.`
            : "";
          transitiveFindings.push({
            severity: "medium",
            category: "Transitive Supply Chain",
            owaspId: "LLM03",
            owaspLabel: OWASP_LABELS.LLM03,
            ruleId: "LLM03-UNVERIFIED-BOUNDARY",
            exposureScope: "reachability_uncertainty",
            exposureClasses,
            unreadImports: peerUnread,
            title: `Unverified downstream boundary at Hop ${current.hop}: ${res.brand} (Grade ${res.grade})`,
            evidence: `Path: ${chainPath}. Incomplete bridge analysis prevents verifying whether peer action(s) are cross-origin exposed: ${topIssues}.${unreadSummary}`,
            remediation: `Complete static or manual review of "${res.brand}" (${res.url}) bridge imports to verify local-only actions are not exposed cross-origin.`,
          });
        } else {
          downstreamPenalty += criticalCount * 20 + highCount * 12;
          transitiveFindings.push({
            severity: criticalCount > 0 ? "critical" : "high",
            category: "Transitive Supply Chain",
            owaspId: "LLM03",
            owaspLabel: OWASP_LABELS.LLM03,
            ruleId: "LLM03-BOUNDARY-EXPOSURE",
            exposureScope: "bridge_shared",
            exposureClasses,
            title: `Transitive Supply-Chain Exposure at Hop ${current.hop}: ${res.brand} (Grade ${res.grade})`,
            evidence: `Path: ${chainPath}. Integration-boundary issues (${criticalCount} Critical, ${highCount} High): ${topIssues}`,
            remediation: `Disconnect or sandbox "${res.brand}" (${res.url}) until its integration-boundary Critical/High findings are remediated.`,
          });
        }
      } else {
        transitiveFindings.push({
          severity: "pass",
          category: "Transitive Supply Chain",
          owaspId: "LLM03",
          owaspLabel: OWASP_LABELS.LLM03,
          ruleId: "LLM03-PEER-VERIFIED",
          exposureScope: "verified",
          title: `Verified downstream peer at Hop ${current.hop}: ${res.brand} (Grade ${res.grade})`,
          evidence: localOnlyFindings.length > 0
            ? `Path: ${chainPath}. No integration-boundary Critical or High findings detected (${localOnlyFindings.length} local-only action finding(s) isolated on peer).`
            : `Path: ${chainPath}. No Critical or High findings detected.`,
          remediation: "No action required.",
        });
      }
    }

    if (current.hop < maxDepth) {
      for (const peer of res.discoveredPeers || []) {
        if (!peer.siteBase || visited.has(peer.siteBase)) continue;
        visited.add(peer.siteBase);
        queue.push({
          url: peer.siteBase,
          hop: current.hop + 1,
          parentUrl: res.url,
          pathLabels,
        });
      }
    }
  }

  if (queue.length > 0) {
    downstreamPenalty += SEVERITY_PENALTY.medium;
    const skippedUrls = queue.slice(0, 5).map((q) => q.url).join(", ");
    transitiveFindings.push({
      severity: "medium",
      category: "Transitive Supply Chain",
      owaspId: "LLM03",
      owaspLabel: OWASP_LABELS.LLM03,
      title: `Supply-chain crawl truncated at ${maxNodes} nodes (${queue.length} peer(s) skipped)`,
      evidence: `Skipped peer(s) due to maxNodes=${maxNodes} cap: ${skippedUrls}${queue.length > 5 ? " ..." : ""}`,
      remediation: "Increase maxNodes or audit skipped peers directly so no downstream risks are omitted.",
    });
  }

  const directScore = rootResult.score;
  const directGrade = rootResult.grade;
  const effectiveScore = Math.max(0, Math.min(directScore, directScore - downstreamPenalty));
  const effectiveGrade = gradeFromScore(effectiveScore);

  const combinedFindings = [...rootResult.findings, ...transitiveFindings];

  // Merge Hop 0 internal graph with multi-hop site topology when peers were crawled
  const mergedGraph =
    hops.length > 1
      ? { nodes: supplyNodes, edges: supplyEdges }
      : rootResult.graph;

  const preliminaryResult = {
    ...rootResult,
    maxDepth,
    directScore,
    directGrade,
    effectiveScore,
    effectiveGrade,
    score: effectiveScore,
    grade: effectiveGrade,
    hops,
    effectiveCauses: hops
      .filter((hop) => hop.hop > 0 && (hop.status === "unreachable" || hop.criticalCount > 0 || hop.highCount > 0))
      .map((hop) => ({
        hop: hop.hop,
        brand: hop.brand,
        url: hop.url,
        status: hop.status,
        criticalCount: hop.criticalCount,
        highCount: hop.highCount,
      })),
    transitiveFindings,
    findings: combinedFindings,
    owaspSummary: computeOwaspSummary(combinedFindings),
    supplyChainGraph: { nodes: supplyNodes, edges: supplyEdges },
    graph: mergedGraph,
  };

  const informationFlow = analyzeInformationFlow(preliminaryResult, hopDetails);
  const formalVerification = verifyFormalInvariants(preliminaryResult, hopDetails);
  let finalScore = effectiveScore;
  if (informationFlow.lethalTrifectaDetected) {
    const firstPath = informationFlow.toxicPaths[0]?.path?.join(" -> ") || "untrusted_source -> private_data -> privileged_sink";
    combinedFindings.push({
      severity: "critical",
      category: "Information Flow & Taint",
      owaspId: "LLM06",
      owaspLabel: OWASP_LABELS.LLM06,
      title: "Potential Lethal Trifecta (Static Indicator)",
      evidence: `Toxic path: ${firstPath}. ${informationFlow.summary}`,
      remediation:
        "Break the Lethal Trifecta by isolating untrusted visitor inputs from private data (sly_data/secrets) or gating privileged sinks behind deterministic human confirmation.",
    });
    finalScore = Math.max(0, effectiveScore - SEVERITY_PENALTY.critical);
  }
  const finalGrade = gradeFromScore(finalScore);
  const owaspSummary = computeOwaspSummary(combinedFindings);

  return {
    ...preliminaryResult,
    schema_version: "1.1.1",
    summary: {
      unknown_mode: combinedFindings.filter((finding) => finding.owaspId === "LLM03-unknown").length,
      ...summarizeHiddenCodepoints(hops.map((hop) => ({ hiddenCodepointCount: hop.hiddenCodepointCount }))),
    },
    effectiveScore: finalScore,
    effectiveGrade: finalGrade,
    score: finalScore,
    grade: finalGrade,
    findings: combinedFindings,
    owaspSummary,
    informationFlow,
    formalVerification,
  };
}
