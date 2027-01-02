import { classificationDecision, requiresClassificationApproval } from "./data-classification.js";

const ACTION_KINDS = new Set(["read", "write", "destructive"]);
const MODES = new Set(["strict", "balanced", "audit-only"]);

function stableSerialize(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Approval params must contain finite numbers.");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableSerialize(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Approval params must contain plain objects.");
    }
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${stableSerialize(value[key])}`).join(",")}}`;
  }
  throw new TypeError("Approval params must be JSON-compatible.");
}

function cryptoProvider() {
  const provider = globalThis.crypto;
  if (
    !provider ||
    !provider.subtle ||
    typeof provider.subtle.digest !== "function" ||
    typeof provider.getRandomValues !== "function"
  ) {
    throw new Error("Web Crypto is required for zero-trust approvals.");
  }
  return provider;
}

async function sha256Hex(text) {
  const digest = await cryptoProvider().subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function randomHex(byteLength = 16) {
  const bytes = cryptoProvider().getRandomValues(new Uint8Array(byteLength));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function canonicalDestination(destination) {
  if (destination === undefined || destination === null || destination === "") return "";
  const value = String(destination).trim();
  if (!value) return "";
  try {
    return new URL(value).href;
  } catch {
    try {
      return new URL(`https://${value}`).href;
    } catch {
      return value.toLowerCase();
    }
  }
}

function destinationHost(destination) {
  if (destination === undefined || destination === null || destination === "") return null;
  const value = String(destination).trim();
  if (!value) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    try {
      url = new URL(`https://${value}`);
    } catch {
      return null;
    }
  }
  return url.hostname ? url.hostname.toLowerCase() : null;
}

function hasDestination(destination) {
  return destination !== undefined && destination !== null && String(destination).trim() !== "";
}

function expiryTime(value) {
  if (typeof value === "number") return value;
  if (typeof value === "string" || value instanceof Date) return Date.parse(value);
  return Number.NaN;
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

export function createZeroTrustRuntime({
  mode = "balanced",
  agents = {},
  tools = {},
  allowedEgressHosts = [],
} = {}) {
  if (!MODES.has(mode)) throw new TypeError(`Unknown zero-trust runtime mode: ${mode}`);
  if (!agents || typeof agents !== "object" || Array.isArray(agents)) {
    throw new TypeError("agents must be an object keyed by agent ID.");
  }
  if (!tools || typeof tools !== "object" || Array.isArray(tools)) {
    throw new TypeError("tools must be an object keyed by tool name.");
  }
  if (!Array.isArray(allowedEgressHosts)) {
    throw new TypeError("allowedEgressHosts must be an array.");
  }

  const allowedHosts = new Set(
    allowedEgressHosts.map((entry) => destinationHost(entry)).filter(Boolean)
  );
  const approvals = new Map();
  const decisions = [];

  function recordDecision({
    agentId,
    sessionId,
    toolName,
    actionKind,
    destinationHost: host,
    decision,
    reasonCode,
    approvalId = null,
    replayed = false,
  }) {
    const event = {
      agentId: typeof agentId === "string" ? agentId : null,
      sessionId: typeof sessionId === "string" ? sessionId : null,
      toolName: typeof toolName === "string" ? toolName : null,
      actionKind: actionKind ?? null,
      destinationHost: host ?? null,
      decision,
      reasonCode,
      timestamp: new Date().toISOString(),
      approvalId,
      replayed,
    };
    if (mode === "audit-only" && decision !== "ALLOW") {
      event.wouldBlock = true;
      event.mode = "audit-only";
    }
    decisions.push(event);
    return event;
  }

  async function evaluate({
    agentId,
    toolName,
    params = {},
    destination,
    approvalToken,
    requireApproval = false,
    sensitiveLabels = [],
  } = {}) {
    if (typeof requireApproval !== "boolean") {
      throw new TypeError("requireApproval must be a boolean.");
    }
    if (!Array.isArray(sensitiveLabels)) {
      throw new TypeError("sensitiveLabels must be an array.");
    }
    const agent = typeof agentId === "string" && hasOwn(agents, agentId) ? agents[agentId] : null;
    const tool = typeof toolName === "string" && hasOwn(tools, toolName) ? tools[toolName] : null;
    const actionKind = tool && ACTION_KINDS.has(tool.actionKind) ? tool.actionKind : null;
    const host = destinationHost(destination);
    const trustedDestination = !hasDestination(destination) || Boolean(host && allowedHosts.has(host));
    const classificationFloor = classificationDecision(sensitiveLabels, {
      trustedDestination,
      profile: mode === "strict" ? "strict" : "balanced",
    });
    const sessionId = agent && typeof agent.sessionId === "string" ? agent.sessionId : null;
    let decision = "DENY";
    let reasonCode = null;
    let approvalId = null;
    let replayed = false;
    let approvalRecord = typeof approvalToken === "string" ? approvals.get(approvalToken) : null;

    if (!agent) {
      reasonCode = "UNKNOWN_AGENT";
    } else if (!tool) {
      reasonCode = "UNKNOWN_TOOL";
    } else if (!actionKind) {
      reasonCode = "INVALID_ACTION_KIND";
    } else if (agent.sessionExpiresAt !== undefined) {
      const expiresAt = expiryTime(agent.sessionExpiresAt);
      if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
        reasonCode = "SESSION_EXPIRED";
      }
    }

    if (!reasonCode && hasDestination(destination) && (!host || !allowedHosts.has(host))) {
      reasonCode = "EGRESS_DENIED";
    }
    if (!reasonCode && classificationFloor === "DENY") {
      reasonCode = "DATA_CLASSIFICATION_EGRESS_DENIED";
    }

    if (!reasonCode) {
      const permissions = Array.isArray(agent.permissions) ? agent.permissions : [];
      if (!permissions.includes(actionKind)) {
        reasonCode = "SCOPED_PERMISSION_DENIED";
      }
    }

    if (!reasonCode) {
      const needsClassificationApproval = requiresClassificationApproval(sensitiveLabels) ||
        classificationFloor === "REQUIRE_APPROVAL";
      const requiresApproval = requireApproval || needsClassificationApproval ||
        actionKind === "destructive" || (actionKind === "write" && mode === "strict");
      if (!requiresApproval) {
        decision = "ALLOW";
        reasonCode = "POLICY_ALLOWED";
      } else if (!approvalToken) {
        decision = "REQUIRE_APPROVAL";
        reasonCode = "APPROVAL_REQUIRED";
      } else if (!approvalRecord) {
        reasonCode = "APPROVAL_MISMATCH";
      } else {
        approvalId = approvalRecord.approvalId;
        const now = Date.now();
        if (approvalRecord.used) {
          replayed = true;
          reasonCode = "APPROVAL_REPLAYED";
        } else if (approvalRecord.expiresAt <= now) {
          reasonCode = "APPROVAL_EXPIRED";
        } else {
          const paramsHash = await sha256Hex(stableSerialize(params));
          const matches =
            approvalRecord.agentId === agentId &&
            approvalRecord.toolName === toolName &&
            approvalRecord.paramsHash === paramsHash &&
            approvalRecord.destination === canonicalDestination(destination);
          if (!matches) {
            reasonCode = "APPROVAL_MISMATCH";
          } else if (approvalRecord.expiresAt <= Date.now()) {
            reasonCode = "APPROVAL_EXPIRED";
          } else {
            approvalRecord.used = true;
            decision = "ALLOW";
            reasonCode = "APPROVAL_VALID";
          }
        }
      }
    }

    const event = recordDecision({
      agentId,
      sessionId,
      toolName,
      actionKind,
      destinationHost: host,
      decision,
      reasonCode,
      approvalId,
      replayed,
    });
    return {
      allowed: decision === "ALLOW",
      decision,
      reasonCode,
      mode,
      actionKind,
      agentId: typeof agentId === "string" ? agentId : null,
      sessionId,
      toolName: typeof toolName === "string" ? toolName : null,
      destinationHost: host,
      approvalId,
      replayed,
      ...(event.wouldBlock ? { wouldBlock: true } : {}),
    };
  }

  async function issueApproval({
    agentId,
    toolName,
    params = {},
    destination,
    ttlMs = 60000,
  } = {}) {
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new TypeError("ttlMs must be a positive finite number.");
    }
    const paramsHash = await sha256Hex(stableSerialize(params));
    const approvalId = randomHex();
    const expiresAt = Date.now() + ttlMs;
    const binding = {
      agentId,
      toolName,
      paramsHash,
      destination: canonicalDestination(destination),
      expiresAt,
      nonce: approvalId,
    };
    const signature = await sha256Hex(stableSerialize(binding));
    const token = `zt1.${approvalId}.${signature}`;
    approvals.set(token, {
      approvalId,
      agentId,
      toolName,
      paramsHash,
      destination: binding.destination,
      expiresAt,
      used: false,
    });
    return token;
  }

  async function executeAuthorized(request = {}) {
    if (typeof request.handler !== "function") {
      throw new TypeError("executeAuthorized requires a handler function.");
    }
    const authorization = await evaluate(request);
    const auditOnlyBypass = mode === "audit-only" && !authorization.allowed;
    if (!authorization.allowed && !auditOnlyBypass) {
      return { ...authorization, auditOnlyBypass: false, executed: false };
    }
    const result = await request.handler();
    return { ...authorization, auditOnlyBypass, executed: true, result };
  }

  return {
    evaluate,
    issueApproval,
    executeAuthorized,
    getDecisionLog() {
      return decisions.map((event) => ({ ...event }));
    },
  };
}
