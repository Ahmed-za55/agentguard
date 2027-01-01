const PROVENANCE_FIELDS = Object.freeze([
  "policyVersion",
  "runtimeVersion",
  "agentId",
  "sessionId",
  "toolName",
  "decision",
  "reasonCode",
  "nonce",
  "issuedAt",
  "expiresAt",
]);

export function createDelegationGuard({ agents = {}, maxDepth = 4 } = {}) {
  if (!agents || typeof agents !== "object" || Array.isArray(agents)) {
    throw new TypeError("agents must be an object keyed by agent ID.");
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 0) {
    throw new TypeError("maxDepth must be a non-negative integer.");
  }

  function authorizeDelegation({
    fromAgentId,
    toAgentId,
    requestedPermissions,
    sessionId,
    callChain = [],
  } = {}) {
    if (!Array.isArray(requestedPermissions) ||
        requestedPermissions.some((permission) => typeof permission !== "string")) {
      throw new TypeError("requestedPermissions must be an array of strings.");
    }
    if (!Array.isArray(callChain) || callChain.some((agentId) => typeof agentId !== "string")) {
      throw new TypeError("callChain must be an array of agent IDs.");
    }

    const fromAgent = getAgent(fromAgentId);
    const toAgent = getAgent(toAgentId);
    if (!fromAgent || !toAgent) return delegationResult("UNKNOWN_AGENT", callChain);

    if (typeof sessionId !== "string" ||
        fromAgent.sessionId !== sessionId ||
        toAgent.sessionId !== sessionId) {
      return delegationResult("SESSION_ISOLATION_VIOLATION", callChain);
    }
    if (callChain.includes(toAgentId)) {
      return delegationResult("DELEGATION_CYCLE_DETECTED", callChain);
    }
    const nextChain = [...callChain, toAgentId];
    if (nextChain.length > maxDepth) {
      return delegationResult("MAX_DELEGATION_DEPTH_EXCEEDED", callChain);
    }

    const fromPermissions = new Set(fromAgent.permissions);
    const toPermissions = new Set(toAgent.permissions);
    if (requestedPermissions.some((permission) =>
      !fromPermissions.has(permission) || !toPermissions.has(permission)
    )) {
      return delegationResult("PRIVILEGE_ESCALATION_DENIED", callChain);
    }

    return {
      allowed: true,
      decision: "ALLOW",
      reasonCode: "DELEGATION_AUTHORIZED",
      callChain: nextChain,
    };
  }

  function getAgent(agentId) {
    if (typeof agentId !== "string" ||
        !Object.prototype.hasOwnProperty.call(agents, agentId)) return null;
    const agent = agents[agentId];
    if (!agent || typeof agent !== "object" || agent.id !== agentId ||
        !Array.isArray(agent.permissions)) return null;
    return agent;
  }

  return { authorizeDelegation };
}

export function createRuntimeProvenanceSigner({
  policyVersion,
  runtimeVersion,
  keyPair,
} = {}) {
  requireNonEmptyString(policyVersion, "policyVersion");
  requireNonEmptyString(runtimeVersion, "runtimeVersion");

  const provider = cryptoProvider();
  const keysPromise = keyPair === undefined
    ? provider.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )
    : Promise.resolve(validateKeyPair(keyPair));

  async function signDecision({
    agentId,
    sessionId,
    toolName,
    decision,
    reasonCode,
    timestamp = Date.now(),
    ttlMs = 30000,
  } = {}) {
    requireNonEmptyString(agentId, "agentId");
    requireNonEmptyString(sessionId, "sessionId");
    requireNonEmptyString(toolName, "toolName");
    requireNonEmptyString(decision, "decision");
    requireNonEmptyString(reasonCode, "reasonCode");
    if (!Number.isFinite(ttlMs) || ttlMs < 0) {
      throw new TypeError("ttlMs must be a finite non-negative number.");
    }
    const issuedAt = normalizeTimestamp(timestamp);
    if (!Number.isFinite(issuedAt)) throw new TypeError("timestamp must be a valid time.");

    const record = {
      policyVersion,
      runtimeVersion,
      agentId,
      sessionId,
      toolName,
      decision,
      reasonCode,
      nonce: randomHex(provider, 16),
      issuedAt,
      expiresAt: issuedAt + ttlMs,
    };
    const payload = provenancePayload(record);
    const keys = await keysPromise;
    const signature = await provider.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keys.privateKey,
      new TextEncoder().encode(stableSerialize(payload))
    );
    return { ...record, signature: bytesToHex(new Uint8Array(signature)) };
  }

  async function verifyDecision(record, {
    expectedPolicyVersion = policyVersion,
    expectedRuntimeVersion = runtimeVersion,
    now = Date.now(),
    seenNonces = new Set(),
  } = {}) {
    if (!(seenNonces instanceof Set)) throw new TypeError("seenNonces must be a Set.");
    if (!Number.isFinite(now)) throw new TypeError("now must be a finite number.");
    if (!isValidProvenanceRecord(record)) return provenanceResult("INVALID_SIGNATURE");

    const payload = provenancePayload(record);
    const signature = record && typeof record.signature === "string" ? hexToBytes(record.signature) : null;
    const keys = await keysPromise;
    const validSignature = signature !== null && await provider.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      keys.publicKey,
      signature,
      new TextEncoder().encode(stableSerialize(payload))
    );
    if (!validSignature) return provenanceResult("INVALID_SIGNATURE");
    if (record.policyVersion !== expectedPolicyVersion ||
        record.runtimeVersion !== expectedRuntimeVersion) {
      return provenanceResult("VERSION_MISMATCH");
    }
    if (!Number.isFinite(record.issuedAt) ||
        !Number.isFinite(record.expiresAt) ||
        record.issuedAt > now ||
        record.expiresAt <= now ||
        record.expiresAt < record.issuedAt) {
      return provenanceResult("PROVENANCE_EXPIRED");
    }
    if (seenNonces.has(record.nonce)) return provenanceResult("PROVENANCE_REPLAYED");

    seenNonces.add(record.nonce);
    return provenanceResult("PROVENANCE_VERIFIED");
  }

  return { signDecision, verifyDecision };
}

function cryptoProvider() {
  const provider = globalThis.crypto;
  if (!provider || !provider.subtle ||
      typeof provider.subtle.generateKey !== "function" ||
      typeof provider.subtle.sign !== "function" ||
      typeof provider.subtle.verify !== "function" ||
      typeof provider.getRandomValues !== "function") {
    throw new Error("Web Crypto with ECDSA support is required for runtime provenance.");
  }
  return provider;
}

function validateKeyPair(keyPair) {
  if (!keyPair || !keyPair.privateKey || !keyPair.publicKey ||
      keyPair.privateKey.type !== "private" || keyPair.publicKey.type !== "public" ||
      keyPair.privateKey.algorithm?.name !== "ECDSA" ||
      keyPair.publicKey.algorithm?.name !== "ECDSA" ||
      keyPair.privateKey.algorithm?.namedCurve !== "P-256" ||
      keyPair.publicKey.algorithm?.namedCurve !== "P-256") {
    throw new TypeError("keyPair must contain ECDSA P-256 privateKey and publicKey keys.");
  }
  return keyPair;
}

function provenancePayload(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return Object.fromEntries(PROVENANCE_FIELDS.map((field) => [field, undefined]));
  }
  return Object.fromEntries(PROVENANCE_FIELDS.map((field) => [field, record[field]]));
}

function isValidProvenanceRecord(record) {
  return Boolean(record && typeof record === "object" && !Array.isArray(record) &&
    PROVENANCE_FIELDS.filter((field) => field !== "issuedAt" && field !== "expiresAt")
      .every((field) => typeof record[field] === "string") &&
    Number.isFinite(record.issuedAt) &&
    Number.isFinite(record.expiresAt));
}

function stableSerialize(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Provenance payload numbers must be finite.");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(stableSerialize).join(",")}]`;
  if (value && typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Provenance payload must contain plain objects.");
    }
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${stableSerialize(value[key])}`).join(",")}}`;
  }
  throw new TypeError("Provenance payload must contain JSON-compatible values.");
}

function normalizeTimestamp(value) {
  if (typeof value === "number") return value;
  if (typeof value === "string" || value instanceof Date) return Date.parse(value);
  return Number.NaN;
}

function randomHex(provider, byteLength) {
  const bytes = provider.getRandomValues(new Uint8Array(byteLength));
  return bytesToHex(bytes);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(value) {
  if (!/^(?:[0-9a-f]{2})+$/i.test(value)) return null;
  return Uint8Array.from(value.match(/.{2}/g), (byte) => parseInt(byte, 16));
}

function delegationResult(reasonCode, callChain) {
  return {
    allowed: false,
    decision: "DENY",
    reasonCode,
    callChain: [...callChain],
  };
}

function provenanceResult(reasonCode) {
  return { valid: reasonCode === "PROVENANCE_VERIFIED", reasonCode };
}

function requireNonEmptyString(value, name) {
  if (typeof value !== "string" || !value.trim()) {
    throw new TypeError(`${name} must be a non-empty string.`);
  }
}
