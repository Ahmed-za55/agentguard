import { classificationSeverity } from "./data-classification.js";

const FACTOR_NAMES = Object.freeze([
  "identityRisk",
  "permissionRisk",
  "dataSensitivity",
  "destinationRisk",
  "toolIntegrityRisk",
  "contextRisk",
]);
const TRUST_LEVELS = Object.freeze({ untrusted: 0, internal: 1, trusted: 2 });
const DEFAULT_WEIGHTS = Object.freeze({
  identityRisk: 1 / 6,
  permissionRisk: 1 / 6,
  dataSensitivity: 1 / 6,
  destinationRisk: 1 / 6,
  toolIntegrityRisk: 1 / 6,
  contextRisk: 1 / 6,
});

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeWeights(weights) {
  if (weights === undefined) return DEFAULT_WEIGHTS;
  if (!isRecord(weights)) throw new TypeError("weights must be an object of normalized factor weights.");

  const keys = Object.keys(weights);
  if (keys.length !== FACTOR_NAMES.length || keys.some((key) => !FACTOR_NAMES.includes(key))) {
    throw new TypeError("weights must include exactly the six risk factors.");
  }
  const total = FACTOR_NAMES.reduce((sum, name) => {
    const weight = weights[name];
    if (typeof weight !== "number" || !Number.isFinite(weight) || weight < 0) {
      throw new TypeError("weights must be finite, non-negative numbers.");
    }
    return sum + weight;
  }, 0);
  if (Math.abs(total - 1) > 1e-9) {
    throw new RangeError("weights must sum to 1.0.");
  }
  return weights;
}

export function computeRiskScore({
  identityRisk = 0,
  permissionRisk = 0,
  dataSensitivity = 0,
  destinationRisk = 0,
  toolIntegrityRisk = 0,
  contextRisk = 0,
  sensitiveLabels = [],
  weights,
} = {}) {
  if (!Array.isArray(sensitiveLabels)) {
    throw new TypeError("sensitiveLabels must be an array.");
  }
  const values = {
    identityRisk,
    permissionRisk,
    dataSensitivity,
    destinationRisk,
    toolIntegrityRisk,
    contextRisk,
  };
  for (const [name, value] of Object.entries(values)) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw new TypeError(`${name} must be a finite number.`);
    }
    values[name] = Math.min(100, Math.max(0, value));
  }
  values.dataSensitivity = Math.max(
    values.dataSensitivity,
    classificationSeverity(sensitiveLabels)
  );

  const normalizedWeights = normalizeWeights(weights);
  const breakdown = {};
  let weightedScore = 0;
  for (const name of FACTOR_NAMES) {
    const contribution = values[name] * normalizedWeights[name];
    breakdown[name] = {
      value: values[name],
      weight: normalizedWeights[name],
      contribution,
    };
    weightedScore += contribution;
  }

  const sensitiveFloor = values.dataSensitivity >= 90;
  const criticalOverride =
    values.toolIntegrityRisk >= 90 ||
    (sensitiveFloor && values.destinationRisk >= 75);
  const hardOverride = criticalOverride || sensitiveFloor;
  const score = criticalOverride
    ? 100
    : Math.round(Math.max(sensitiveFloor ? 50 : 0, Math.min(100, Math.max(0, weightedScore))) * 1e10) / 1e10;
  const band = score < 25
    ? "LOW"
    : score < 50
      ? "MEDIUM"
      : score < 75
        ? "HIGH"
        : "CRITICAL";
  const decision = band === "LOW"
    ? "ALLOW"
    : band === "MEDIUM"
      ? "REVIEW"
      : band === "HIGH"
        ? "REQUIRE_APPROVAL"
        : "DENY";

  return { score, band, decision, breakdown, hardOverride };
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

async function sha256Hex(value) {
  const provider = globalThis.crypto;
  if (!provider || !provider.subtle || typeof provider.subtle.digest !== "function") {
    throw new Error("Web Crypto is required for automatic taint fingerprints.");
  }
  const digest = await provider.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(textValue(value))
  );
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function visitValues(value, callback, seen = new WeakSet()) {
  callback(value);
  if (!value || typeof value !== "object" || seen.has(value)) return;
  seen.add(value);
  for (const child of Object.values(value)) visitValues(child, callback, seen);
}

function uniqueEntries(entries) {
  const byFingerprint = new Map();
  for (const entry of entries) {
    if (!entry || typeof entry.fingerprint !== "string") continue;
    const existing = byFingerprint.get(entry.fingerprint);
    if (!existing) {
      byFingerprint.set(entry.fingerprint, {
        ...entry,
        labels: Array.isArray(entry.labels) ? [...entry.labels] : [],
        provenance: Array.isArray(entry.provenance) ? [...entry.provenance] : [],
      });
      continue;
    }

    existing.labels = [...new Set([...existing.labels, ...(entry.labels || [])])];
    if (TRUST_LEVELS[entry.trustLevel] < TRUST_LEVELS[existing.trustLevel]) {
      existing.trustLevel = entry.trustLevel;
    }
    for (const step of entry.provenance || []) {
      if (step && existing.provenance[existing.provenance.length - 1] !== step) {
        existing.provenance.push(step);
      }
    }
    if (entry.agentId) existing.agentId = entry.agentId;
  }
  return [...byFingerprint.values()];
}

function normalizeTrustLevel(value) {
  if (!Object.prototype.hasOwnProperty.call(TRUST_LEVELS, value)) {
    throw new TypeError("trustLevel must be 'untrusted', 'internal', or 'trusted'.");
  }
  return value;
}

export function createAutoTaintInstrumenter({
  taintEgress,
  defaultSourceTrust = "untrusted",
} = {}) {
  if (!taintEgress || typeof taintEgress.tagValue !== "function" ||
      typeof taintEgress.propagate !== "function" ||
      typeof taintEgress.evaluateEgress !== "function") {
    throw new TypeError("taintEgress must provide tagValue, propagate, and evaluateEgress.");
  }
  normalizeTrustLevel(defaultSourceTrust);

  const entriesByFingerprint = new Map();

  function remember(fingerprint, entry) {
    if (!entriesByFingerprint.has(fingerprint)) entriesByFingerprint.set(fingerprint, []);
    const entries = entriesByFingerprint.get(fingerprint);
    if (!entries.includes(entry)) entries.push(entry);
  }

  async function entriesFor(value) {
    const found = [];
    const fingerprints = [];
    visitValues(value, (item) => fingerprints.push(sha256Hex(item)));
    for (const fingerprint of await Promise.all(fingerprints)) {
      found.push(...(entriesByFingerprint.get(fingerprint) || []));
    }
    return uniqueEntries(found);
  }

  function wrapSource(name, fn, { trustLevel = defaultSourceTrust, labels = [] } = {}) {
    if (typeof name !== "string" || !name) throw new TypeError("source name must be a non-empty string.");
    if (typeof fn !== "function") throw new TypeError("source fn must be a function.");
    if (!Array.isArray(labels)) throw new TypeError("source labels must be an array.");
    const trust = normalizeTrustLevel(trustLevel);

    return async function (...args) {
      const value = await fn.apply(this, args);
      const fingerprints = new Set();
      const values = [];
      visitValues(value, (item) => values.push(item));
      for (const item of values) {
        const entry = await taintEgress.tagValue({
          value: item,
          source: name,
          trustLevel: trust,
          labels,
        });
        if (!fingerprints.has(entry.fingerprint)) {
          fingerprints.add(entry.fingerprint);
          remember(entry.fingerprint, entry);
        }
      }
      return value;
    };
  }

  function wrapTool(name, fn, { agentId } = {}) {
    if (typeof name !== "string" || !name) throw new TypeError("tool name must be a non-empty string.");
    if (typeof fn !== "function") throw new TypeError("tool fn must be a function.");
    if (agentId !== undefined && (typeof agentId !== "string" || !agentId)) {
      throw new TypeError("agentId must be a non-empty string when provided.");
    }

    return async function (...args) {
      const inputs = uniqueEntries((await Promise.all(args.map(entriesFor))).flat());
      const value = await fn.apply(this, args);
      if (!inputs.length) return value;

      const outputValues = [];
      visitValues(value, (item) => outputValues.push(item));
      const fingerprints = new Set();
      for (const outputValue of outputValues) {
        const entry = await taintEgress.propagate({
          inputs,
          transform: name,
          outputValue,
          targetAgentId: name,
        });
        if (agentId) entry.agentId = agentId;
        if (!fingerprints.has(entry.fingerprint)) {
          fingerprints.add(entry.fingerprint);
          remember(entry.fingerprint, entry);
        }
      }
      return value;
    };
  }

  function wrapSink(name, fn, { destination, approvalToken, approvalVerifier } = {}) {
    if (typeof name !== "string" || !name) throw new TypeError("sink name must be a non-empty string.");
    if (typeof fn !== "function") throw new TypeError("sink fn must be a function.");
    if (typeof destination !== "string" || !destination) {
      throw new TypeError("sink destination must be a non-empty URL or host.");
    }
    if (approvalVerifier !== undefined && typeof approvalVerifier !== "function") {
      throw new TypeError("approvalVerifier must be a function when provided.");
    }

    return async function (...args) {
      const taintEntries = uniqueEntries((await Promise.all(args.map(entriesFor))).flat());
      const payload = args.length === 1 ? args[0] : args;
      const verdict = await taintEgress.evaluateEgress({
        url: /^[a-z][a-z0-9+.-]*:\/\//i.test(destination) ? destination : `https://${destination}`,
        payload,
        taintEntries,
      });
      const needsHumanApproval = verdict?.decision === "REQUIRE_APPROVAL";
      const humanApproved = needsHumanApproval &&
        typeof approvalToken === "string" &&
        approvalToken.length > 0 &&
        typeof approvalVerifier === "function" &&
        await approvalVerifier({
          approvalToken,
          sinkName: name,
          destination,
          payload,
          taintEntries,
          verdict,
        }) === true;
      if ((!verdict || verdict.allowed !== true) && !humanApproved) {
        const error = new Error(`Tainted egress blocked at ${name}: ${verdict?.reasonCode || "INVALID_GATE_RESULT"}.`);
        error.code = "TAINT_EGRESS_BLOCKED";
        error.verdict = verdict;
        throw error;
      }
      return fn.apply(this, args);
    };
  }

  return { wrapSource, wrapTool, wrapSink };
}
