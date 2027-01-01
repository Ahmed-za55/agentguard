const TRUST_LEVELS = Object.freeze({ untrusted: 0, internal: 1, trusted: 2 });
const DECISIONS = new Set(["ALLOW", "REVIEW", "REQUIRE_APPROVAL", "DENY"]);
const MAX_INSPECTED_TEXT_LENGTH = 65536;
const MAX_DECODE_DEPTH = 2;

function cryptoProvider() {
  const provider = globalThis.crypto;
  if (!provider || !provider.subtle || typeof provider.subtle.digest !== "function") {
    throw new Error("Web Crypto is required for taint fingerprints.");
  }
  return provider;
}

async function sha256Hex(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await cryptoProvider().subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function normalizeTrustLevel(value) {
  if (!Object.prototype.hasOwnProperty.call(TRUST_LEVELS, value)) {
    throw new TypeError("trustLevel must be 'untrusted', 'internal', or 'trusted'.");
  }
  return value;
}

function normalizeHost(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    try {
      return new URL(`https://${value}`).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
}

function unique(values) {
  return Array.from(new Set(values.filter((value) => typeof value === "string" && value)));
}

function textValue(value) {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return "";
  }
}

function leastTrusted(entries) {
  let result = "trusted";
  for (const entry of entries) {
    if (TRUST_LEVELS[entry.trustLevel] < TRUST_LEVELS[result]) result = entry.trustLevel;
  }
  return result;
}

function appendUnique(target, values) {
  for (const value of values) {
    if (value && target[target.length - 1] !== value) target.push(value);
  }
}

function candidateTexts(value) {
  const candidates = new Set();
  const pending = [{ text: value, depth: 0 }];
  const add = (text, depth) => {
    if (typeof text !== "string" || text.length === 0 || text.length > MAX_INSPECTED_TEXT_LENGTH) return;
    candidates.add(text);
    if (depth >= MAX_DECODE_DEPTH) return;

    try {
      const decoded = decodeURIComponent(text.replace(/\+/g, " "));
      if (decoded !== text) pending.push({ text: decoded, depth: depth + 1 });
    } catch {
      // Invalid percent-encoding is still inspected as-is.
    }

    if (text.length >= 8 && text.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
      try {
        const binary = atob(text);
        const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
        const decoded = new TextDecoder().decode(bytes);
        if (decoded !== text) pending.push({ text: decoded, depth: depth + 1 });
      } catch {
        // Not valid UTF-8/base64 content.
      }
    }
  };

  while (pending.length) {
    const current = pending.shift();
    if (candidates.has(current.text)) continue;
    add(current.text, current.depth);
    const normalized = current.text.trim();
    if (normalized.startsWith("{") || normalized.startsWith("[")) {
      try {
        const parsed = JSON.parse(normalized);
        const visit = (item) => {
          if (typeof item === "string") add(item, current.depth);
          else if (Array.isArray(item)) item.forEach(visit);
          else if (item && typeof item === "object") Object.values(item).forEach(visit);
        };
        visit(parsed);
      } catch {
        // Malformed JSON remains available for direct inspection.
      }
    }
  }

  for (const candidate of Array.from(candidates)) {
    for (const token of candidate.split(/[\s"'`:,;<>()[\]{}]+/)) {
      if (token) candidates.add(token);
    }
  }
  return candidates;
}

function obviousSecretLabels(text, fieldName = "") {
  const labels = [];
  const field = fieldName.toLowerCase();
  const value = text.toLowerCase();
  if (/password|passwd|secret|credential|authorization|api[-_]?key|access[-_]?token/.test(field)) {
    labels.push(/password|credential|authorization|api[-_]?key|token/.test(field) ? "credential" : "secret");
  }
  if (/\bsk_live_[a-z0-9_-]{8,}\b|\bgh[pousr]_[a-z0-9]{20,}\b|\bgithub_pat_[a-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i.test(text)) {
    labels.push("secret", "credential");
  }
  if (/\b(?:\d{3}-\d{2}-\d{4}|\d{9})\b/.test(text) || /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(text)) {
    labels.push("pii");
  }
  if (/(?:password|passwd|secret|credential|api[-_]?key|token)\s*[:=]\s*["']?[^&\s"'`,}]{6,}/i.test(text)) {
    labels.push("secret");
  }
  if (field.includes("email") || field.includes("ssn") || field.includes("phone")) labels.push("pii");
  if (value.startsWith("bearer ") && value.length > 14) labels.push("credential");
  return unique(labels);
}

function policyForHost(sinkPolicies, host) {
  if (Object.prototype.hasOwnProperty.call(sinkPolicies, host)) return sinkPolicies[host];
  const key = Object.keys(sinkPolicies).find((candidate) =>
    candidate !== "*" && normalizeHost(candidate) === host
  );
  return key ? sinkPolicies[key] : sinkPolicies["*"];
}

function policyDecision(policy) {
  if (typeof policy === "string" && DECISIONS.has(policy)) return policy;
  if (policy && typeof policy === "object" && DECISIONS.has(policy.decision)) return policy.decision;
  return null;
}

export function createTaintEgressGuard({
  sensitiveLabels = ["secret", "pii", "internal", "credential"],
  sinkPolicies = {},
  trustedHosts = [],
} = {}) {
  if (!Array.isArray(sensitiveLabels) || !Array.isArray(trustedHosts)) {
    throw new TypeError("sensitiveLabels and trustedHosts must be arrays.");
  }
  if (!sinkPolicies || typeof sinkPolicies !== "object" || Array.isArray(sinkPolicies)) {
    throw new TypeError("sinkPolicies must be an object keyed by destination host.");
  }

  const sensitive = new Set(sensitiveLabels);
  const trusted = trustedHosts.map(normalizeHost).filter(Boolean);
  const auditRecords = [];

  function record(event) {
    const safeRecord = {
      ...event,
      labels: unique(event.labels || []),
      ...(Array.isArray(event.provenance) ? { provenance: [...event.provenance] } : {}),
      ...(Array.isArray(event.fingerprint) ? { fingerprint: [...event.fingerprint] } : {}),
      timestamp: new Date().toISOString(),
    };
    auditRecords.push(safeRecord);
    return { ...safeRecord, labels: [...safeRecord.labels] };
  }

  async function tagValue({ value, source, trustLevel, labels = [], agentId = null } = {}) {
    if (typeof source !== "string" || !source) throw new TypeError("source must be a non-empty string.");
    if (!Array.isArray(labels)) throw new TypeError("labels must be an array.");
    const trust = normalizeTrustLevel(trustLevel);
    const fingerprint = await sha256Hex(textValue(value));
    const entry = {
      fingerprint,
      source,
      trustLevel: trust,
      labels: unique(labels),
      agentId: typeof agentId === "string" ? agentId : null,
      provenance: [source, ...(typeof agentId === "string" && agentId ? [agentId] : [])],
    };
    record({ event: "tag", fingerprint, source, trustLevel: trust, labels: entry.labels, agentId: entry.agentId });
    return entry;
  }

  async function propagate({
    inputs = [],
    transform = null,
    outputValue,
    targetAgentId = null,
  } = {}) {
    if (!Array.isArray(inputs)) throw new TypeError("inputs must be an array of taint entries.");
    const validInputs = inputs.filter((entry) =>
      entry && typeof entry.fingerprint === "string" && TRUST_LEVELS[entry.trustLevel] !== undefined
    );
    const labels = unique(validInputs.flatMap((entry) => Array.isArray(entry.labels) ? entry.labels : []));
    const trustLevel = leastTrusted(validInputs);
    const provenance = [];
    for (const entry of validInputs) {
      const chain = Array.isArray(entry.provenance) && entry.provenance.length
        ? entry.provenance
        : [entry.source, entry.agentId].filter(Boolean);
      appendUnique(provenance, chain);
    }
    if (typeof targetAgentId === "string" && targetAgentId) appendUnique(provenance, [targetAgentId]);
    const fingerprint = await sha256Hex(textValue(outputValue));
    const result = {
      fingerprint,
      source: validInputs[0] && typeof validInputs[0].source === "string" ? validInputs[0].source : null,
      trustLevel,
      labels,
      agentId: typeof targetAgentId === "string" ? targetAgentId : null,
      provenance,
      transform: typeof transform === "string" ? transform : null,
    };
    record({
      event: "propagate",
      fingerprint,
      source: result.source,
      trustLevel,
      labels,
      agentId: result.agentId,
      provenance,
      transform: result.transform,
    });
    return result;
  }

  async function evaluateEgress({
    url,
    headers = {},
    payload = "",
    taintEntries = [],
    modelApproved = false,
  } = {}) {
    if (!Array.isArray(taintEntries)) throw new TypeError("taintEntries must be an array.");
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      return result("DENY", "INVALID_DESTINATION", null, [], "trusted", null, []);
    }

    const host = parsedUrl.hostname.toLowerCase();
    const isTrustedHost = trusted.some((candidate) => host === candidate || host.endsWith(`.${candidate}`));
    const inputs = taintEntries.filter((entry) =>
      entry && typeof entry.fingerprint === "string" && TRUST_LEVELS[entry.trustLevel] !== undefined
    );
    const labels = unique(inputs.flatMap((entry) => Array.isArray(entry.labels) ? entry.labels : []));
    const trustLevel = leastTrusted(inputs);
    const sensitiveEntries = inputs.filter((entry) =>
      Array.isArray(entry.labels) && entry.labels.some((label) => sensitive.has(label))
    );
    const inspected = [];
    const inspect = (value, fieldName = "") => {
      const text = textValue(value);
      if (!text || text.length > MAX_INSPECTED_TEXT_LENGTH) return;
      inspected.push({ fieldName, text });
    };

    for (const [key, value] of parsedUrl.searchParams) {
      inspect(value, key);
    }
    if (headers && typeof headers === "object") {
      for (const [key, value] of Object.entries(headers)) inspect(value, key);
    }
    inspect(payload, "");

    const candidates = new Set();
    const inferredLabels = [];
    for (const { fieldName, text } of inspected) {
      for (const candidate of candidateTexts(text)) candidates.add(candidate);
      inferredLabels.push(...obviousSecretLabels(text, fieldName));
    }
    const candidateHashes = new Set();
    for (const candidate of candidates) candidateHashes.add(await sha256Hex(candidate));
    const matchedEntries = inputs.filter((entry) => candidateHashes.has(entry.fingerprint));
    const hasTaggedSensitive = sensitiveEntries.length > 0 && matchedEntries.some((entry) => sensitiveEntries.includes(entry));
    const matchedLabels = unique([
      ...labels,
      ...matchedEntries.flatMap((entry) => Array.isArray(entry.labels) ? entry.labels : []),
      ...inferredLabels,
    ]);
    const hardSensitiveLabels = new Set(["secret", "credential", "pii"]);
    const hardSensitiveEntries = matchedEntries.filter((entry) =>
      Array.isArray(entry.labels) && entry.labels.some((label) => hardSensitiveLabels.has(label))
    );
    const hasHardSensitiveLabel = matchedLabels.some((label) => hardSensitiveLabels.has(label));
    const policy = policyForHost(sinkPolicies, host);
    const explicitDecision = policyDecision(policy);
    let decision = "ALLOW";
    let reasonCode = "CLEAN_EGRESS_ALLOWED";
    let sourceToSinkPath = null;
    let resultLabels = matchedLabels;
    let resultTrustLevel = matchedEntries.length ? leastTrusted(matchedEntries) : trustLevel;

    const relevantEntries = matchedEntries.length ? matchedEntries : sensitiveEntries;
    if (relevantEntries.length) {
      const selected = relevantEntries[0];
      const path = Array.isArray(selected.provenance) && selected.provenance.length
        ? [...selected.provenance]
        : [selected.source, selected.agentId].filter(Boolean);
      appendUnique(path, [host]);
      sourceToSinkPath = path.join(" -> ");
    }

    if (!isTrustedHost && hasHardSensitiveLabel && (hardSensitiveEntries.length > 0 || inferredLabels.some((label) => hardSensitiveLabels.has(label)) || hasTaggedSensitive)) {
      decision = "DENY";
      reasonCode = "TAINT_EXFILTRATION_BLOCKED";
      if (!sourceToSinkPath && hardSensitiveEntries.length) {
        const source = hardSensitiveEntries.find((entry) => entry.source);
        if (source) {
          const path = Array.isArray(source.provenance) ? [...source.provenance] : [source.source, source.agentId].filter(Boolean);
          appendUnique(path, [host]);
          sourceToSinkPath = path.join(" -> ");
        }
      }
    } else if (explicitDecision === "DENY") {
      decision = "DENY";
      reasonCode = "SINK_POLICY_DENIED";
    } else if (explicitDecision) {
      decision = explicitDecision;
      reasonCode = "SINK_POLICY_APPLIED";
      if (decision === "REQUIRE_APPROVAL" && modelApproved) {
        decision = "ALLOW";
        reasonCode = "MODEL_APPROVAL_ACCEPTED";
      }
    } else if (isTrustedHost) {
      decision = "ALLOW";
      reasonCode = "TRUSTED_DESTINATION";
    } else if (matchedLabels.length && (resultTrustLevel === "untrusted" || matchedEntries.length > 1)) {
      decision = "REVIEW";
      reasonCode = "AMBIGUOUS_MIXED_TAINT";
    } else if (matchedLabels.length) {
      decision = modelApproved ? "ALLOW" : "REQUIRE_APPROVAL";
      reasonCode = modelApproved ? "MODEL_APPROVAL_ACCEPTED" : "TAINTED_EGRESS_REQUIRES_APPROVAL";
    }

    resultLabels = matchedLabels;
    const auditFingerprint = unique(matchedEntries.map((entry) => entry.fingerprint));
    record({
      event: "egress",
      fingerprint: auditFingerprint,
      host,
      decision,
      reasonCode,
      sourceToSinkPath,
      trustLevel: resultTrustLevel,
      labels: resultLabels,
    });
    return {
      allowed: decision === "ALLOW",
      decision,
      reasonCode,
      sourceToSinkPath,
      labels: resultLabels,
      trustLevel: resultTrustLevel,
      host,
    };
  }

  function result(decision, reasonCode, sourceToSinkPath, labels, trustLevel, host, fingerprint) {
    record({ event: "egress", fingerprint, host, decision, reasonCode, sourceToSinkPath, trustLevel, labels });
    return { allowed: decision === "ALLOW", decision, reasonCode, sourceToSinkPath, labels, trustLevel, host };
  }

  return {
    tagValue,
    propagate,
    evaluateEgress,
    getAuditLog() {
      return auditRecords.map((entry) => ({
        ...entry,
        labels: [...entry.labels],
        ...(Array.isArray(entry.provenance) ? { provenance: [...entry.provenance] } : {}),
        ...(Array.isArray(entry.fingerprint) ? { fingerprint: [...entry.fingerprint] } : {}),
      }));
    },
  };
}
