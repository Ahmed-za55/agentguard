import { classificationDecision, classifySensitiveData } from "./data-classification.js";

const TRUST_LEVELS = Object.freeze({ untrusted: 0, internal: 1, trusted: 2 });
const DECISIONS = new Set(["ALLOW", "REVIEW", "REQUIRE_APPROVAL", "DENY"]);
const DECISION_RANK = Object.freeze({ ALLOW: 0, REVIEW: 1, REQUIRE_APPROVAL: 2, DENY: 3 });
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
  profile = "balanced",
} = {}) {
  if (!Array.isArray(sensitiveLabels) || !Array.isArray(trustedHosts)) {
    throw new TypeError("sensitiveLabels and trustedHosts must be arrays.");
  }
  if (!sinkPolicies || typeof sinkPolicies !== "object" || Array.isArray(sinkPolicies)) {
    throw new TypeError("sinkPolicies must be an object keyed by destination host.");
  }
  if (!["strict", "balanced"].includes(profile)) {
    throw new TypeError("profile must be 'strict' or 'balanced'.");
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
    humanApprovalVerified = false,
    profile: requestProfile = profile,
  } = {}) {
    if (!Array.isArray(taintEntries)) throw new TypeError("taintEntries must be an array.");
    if (typeof humanApprovalVerified !== "boolean") {
      throw new TypeError("humanApprovalVerified must be a boolean.");
    }
    if (!["strict", "balanced"].includes(requestProfile)) {
      throw new TypeError("profile must be 'strict' or 'balanced'.");
    }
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
      inferredLabels.push(...classifySensitiveData({ [fieldName || "value"]: text }));
    }
    const candidateHashes = new Set();
    for (const candidate of candidates) candidateHashes.add(await sha256Hex(candidate));
    const matchedEntries = inputs.filter((entry) => candidateHashes.has(entry.fingerprint));
    const matchedLabels = unique([
      ...labels,
      ...matchedEntries.flatMap((entry) => Array.isArray(entry.labels) ? entry.labels : []),
      ...inferredLabels,
    ]);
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

    if (explicitDecision === "DENY") {
      decision = "DENY";
      reasonCode = "SINK_POLICY_DENIED";
    } else if (explicitDecision) {
      decision = explicitDecision;
      reasonCode = "SINK_POLICY_APPLIED";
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

    const classificationFloor = classificationDecision(matchedLabels, {
      trustedDestination: isTrustedHost,
      profile: requestProfile,
    });
    if (DECISION_RANK[classificationFloor] > DECISION_RANK[decision]) {
      decision = classificationFloor;
      reasonCode = classificationFloor === "DENY"
        ? "TAINT_EXFILTRATION_BLOCKED"
        : "DATA_CLASSIFICATION_APPROVAL_REQUIRED";
    }
    const approvalMayAuthorizePii = requestProfile === "balanced" &&
      matchedLabels.includes("pii") &&
      !matchedLabels.some((label) => ["secret", "credential"].includes(label));
    if (classificationFloor === "REQUIRE_APPROVAL" && humanApprovalVerified &&
        (isTrustedHost || approvalMayAuthorizePii) && decision !== "DENY") {
      decision = "ALLOW";
      reasonCode = "HUMAN_APPROVAL_ACCEPTED";
    }
    if (!isTrustedHost && classificationFloor === "DENY") {
      reasonCode = "TAINT_EXFILTRATION_BLOCKED";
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
