import { computeRiskScore } from "./risk-and-auto-taint.js";
import {
  classificationSeverity,
  classifySensitiveData,
  requiresClassificationApproval,
} from "./data-classification.js";

const DESTINATION_POLICY = Symbol("agentguard.destinationPolicy");
const DECISIONS = new Set(["ALLOW", "REVIEW", "REQUIRE_APPROVAL", "DENY"]);
const ACTION_KINDS = new Set(["read", "write", "destructive"]);
const GATE_TIMEOUT_MS = 5000;
const DECISION_RANK = Object.freeze({
  ALLOW: 0,
  REVIEW: 1,
  REQUIRE_APPROVAL: 2,
  DENY: 3,
});

function stricterDecision(left, right) {
  return DECISION_RANK[right] > DECISION_RANK[left] ? right : left;
}

function gateRisk(decision, missingRisk = 25) {
  switch (decision) {
    case "ALLOW": return 0;
    case "REVIEW": return 50;
    case "REQUIRE_APPROVAL": return 75;
    case "DENY": return 100;
    default: return missingRisk;
  }
}

function stableSerialize(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Values must contain finite numbers.");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(stableSerialize).join(",")}]`;
  if (value && typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Values must contain plain objects.");
    }
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${stableSerialize(value[key])}`).join(",")}}`;
  }
  throw new TypeError("Values must be JSON-compatible.");
}

function cryptoProvider() {
  const provider = globalThis.crypto;
  if (!provider || !provider.subtle || typeof provider.subtle.digest !== "function") {
    throw new Error("Web Crypto is required for execution firewall hashing.");
  }
  return provider;
}

async function sha256Hex(value) {
  const digest = await cryptoProvider().subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function cloneValue(value) {
  return JSON.parse(stableSerialize(value));
}

function deepFreeze(value, seen = new WeakSet()) {
  if (!value || typeof value !== "object" || seen.has(value)) return value;
  seen.add(value);
  for (const child of Object.values(value)) deepFreeze(child, seen);
  return Object.freeze(value);
}

function safeReason(result) {
  return typeof result?.reasonCode === "string" &&
    /^[A-Z0-9_]{1,80}$/.test(result.reasonCode)
    ? result.reasonCode
    : "INVALID_GATE_RESULT";
}

function validGateResult(result) {
  return Boolean(result && typeof result === "object" &&
    DECISIONS.has(result.decision) &&
    result.allowed === (result.decision === "ALLOW"));
}

function hostFromDestination(destination) {
  if (typeof destination !== "string" || !destination.trim()) return null;
  try {
    return new URL(destination).hostname.toLowerCase();
  } catch {
    try {
      return new URL(`https://${destination}`).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
}

function normalizeDestinationHost(destination) {
  const host = hostFromDestination(destination);
  return host ? host.replace(/\.$/, "") : null;
}

function identity(serverId, toolName) {
  return JSON.stringify([serverId, toolName]);
}

function compareDefinitions(registered, request) {
  try {
    return registered.version === request.version &&
      stableSerialize(registered.schema) === stableSerialize(request.schema) &&
      stableSerialize(registered.permissions) ===
        stableSerialize(Array.from(new Set(request.permissions)).sort()) &&
      registered.description === request.description;
  } catch {
    return false;
  }
}

function withTimeout(operation) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("GATE_TIMEOUT")), GATE_TIMEOUT_MS);
  });
  return Promise.race([Promise.resolve().then(operation), timeout]).finally(() => clearTimeout(timer));
}

function auditCopy(entry) {
  return deepFreeze(cloneValue(entry));
}

export function createExecutionFirewall({
  profile = "balanced",
  mode = "balanced",
  zeroTrust,
  taintEgress,
  mcpGuard,
  hostGuard,
  broker,
  requireBroker = profile === "strict",
  delegationGuard,
  provenanceSigner,
  now = () => Date.now(),
} = {}) {
  if (!["strict", "balanced", "custom"].includes(profile)) {
    throw new TypeError(`Unknown execution firewall profile: ${profile}`);
  }
  if (!["strict", "balanced", "audit-only"].includes(mode)) {
    throw new TypeError(`Unknown execution firewall mode: ${mode}`);
  }
  const missingGuards = ["zeroTrust", "taintEgress", "mcpGuard", "hostGuard"]
    .filter((name) => !({ zeroTrust, taintEgress, mcpGuard, hostGuard })[name]);
  if (profile === "strict" && missingGuards.length) {
    throw new TypeError(`Strict execution firewall requires guards: ${missingGuards.join(", ")}.`);
  }
  if (profile === "balanced" && missingGuards.some((name) =>
    name === "zeroTrust" || name === "taintEgress")) {
    throw new TypeError("Balanced execution firewall requires zeroTrust and taintEgress guards.");
  }
  if (zeroTrust && typeof zeroTrust.evaluate !== "function") {
    throw new TypeError("zeroTrust must provide evaluate.");
  }
  if (taintEgress && typeof taintEgress.evaluateEgress !== "function") {
    throw new TypeError("taintEgress must provide evaluateEgress.");
  }
  if (mcpGuard && (typeof mcpGuard.pinTool !== "function" ||
      typeof mcpGuard.verifyToolInvocation !== "function")) {
    throw new TypeError("mcpGuard must provide pinTool and verifyToolInvocation.");
  }
  if (hostGuard && (typeof hostGuard.checkPathAccess !== "function" ||
      typeof hostGuard.checkNetworkEgress !== "function" ||
      typeof hostGuard.enforceLimits !== "function")) {
    throw new TypeError("hostGuard must provide checkPathAccess, checkNetworkEgress, and enforceLimits.");
  }
  if (broker && (typeof broker.createBrokerContext !== "function" ||
      typeof broker.executeBrokered !== "function")) {
    throw new TypeError("broker must provide createBrokerContext and executeBrokered.");
  }
  if (typeof now !== "function") throw new TypeError("now must be a function.");
  if (typeof requireBroker !== "boolean") {
    throw new TypeError("requireBroker must be a boolean.");
  }
  if (provenanceSigner && typeof provenanceSigner.signDecision !== "function") {
    throw new TypeError("provenanceSigner must provide signDecision.");
  }

  const definitions = new Map();
  const handlers = new Map();
  const handlerExecutionOptions = new Map();
  const auditLog = [];
  const incompleteGuards = Object.freeze(missingGuards);
  let previousHash = "0".repeat(64);
  let auditTail = Promise.resolve();

  function publicMetadata(definition) {
    return deepFreeze(cloneValue({
      serverId: definition.serverId,
      toolName: definition.toolName,
      version: definition.version,
      schema: definition.schema,
      permissions: definition.permissions,
      description: definition.description,
      actionKind: definition.actionKind,
      capabilities: definition.capabilities,
    }));
  }

  async function registerTool({
    serverId,
    toolName,
    version,
    schema,
    permissions,
    description = "",
    actionKind = "read",
    capabilities = [],
    handler,
    trusted,
    handlerSource,
  } = {}) {
    if (typeof serverId !== "string" || !serverId.trim() ||
        typeof toolName !== "string" || !toolName.trim() ||
        typeof version !== "string" || !version.trim()) {
      throw new TypeError("serverId, toolName, and version must be non-empty strings.");
    }
    if (!Array.isArray(permissions) || permissions.some((permission) => typeof permission !== "string")) {
      throw new TypeError("permissions must be an array of strings.");
    }
    if (!Array.isArray(capabilities) ||
        capabilities.some((capability) => typeof capability !== "string")) {
      throw new TypeError("capabilities must be an array of strings.");
    }
    if (typeof description !== "string" || !ACTION_KINDS.has(actionKind) ||
        typeof handler !== "function") {
      throw new TypeError("Tool description, actionKind, or handler is invalid.");
    }
    if (trusted !== undefined && typeof trusted !== "boolean") {
      throw new TypeError("trusted must be a boolean.");
    }
    if (handlerSource !== undefined &&
        !(typeof handlerSource === "string" && handlerSource.trim() ||
          typeof handlerSource === "function")) {
      throw new TypeError("handlerSource must be a non-empty string or function.");
    }
    const toolId = identity(serverId, toolName);
    if (definitions.has(toolId)) throw new Error("Tool is already registered.");

    const definition = {
      serverId,
      toolName,
      version,
      schema: cloneValue(schema),
      permissions: Array.from(new Set(permissions)).sort(),
      description,
      actionKind,
      capabilities: Array.from(new Set(capabilities)).sort(),
    };
    stableSerialize(definition.schema);
    if (mcpGuard) {
      const pinned = await withTimeout(() => mcpGuard.pinTool(definition));
      if (!validGateResult(pinned) || pinned.decision !== "ALLOW") {
        throw new Error("MCP tool pinning failed closed.");
      }
    }

    definitions.set(toolId, deepFreeze(definition));
    handlers.set(toolId, handler);
    handlerExecutionOptions.set(toolId, { trusted, handlerSource });
    return publicMetadata(definition);
  }

  async function appendAudit({
    agentId,
    sessionId,
    serverId,
    toolName,
    destination,
    actionKind,
    paramsHash,
    decision,
    reasonCode,
    timestamp,
    riskScore,
    riskBand,
    riskBreakdown,
    provenance,
    error = false,
  }) {
    const append = async () => {
      const entry = {
        agentId: typeof agentId === "string" ? agentId : null,
        sessionId: typeof sessionId === "string" ? sessionId : null,
        serverId: typeof serverId === "string" ? serverId : null,
        toolName: typeof toolName === "string" ? toolName : null,
        destinationHost: hostFromDestination(destination),
        actionKind: ACTION_KINDS.has(actionKind) ? actionKind : null,
        paramsHash,
        decision,
        reasonCode,
        riskScore,
        riskBand,
        riskBreakdown,
        incompleteGuards,
        timestamp,
        prevHash: previousHash,
        ...(provenance ? { provenance } : {}),
        ...(error ? { error: true } : {}),
      };
      const entryHash = await sha256Hex(stableSerialize(entry));
      const stored = deepFreeze({ ...entry, entryHash });
      auditLog.push(stored);
      previousHash = entryHash;
      return stored;
    };
    const pending = auditTail.then(append);
    auditTail = pending.catch(() => {});
    return pending;
  }

  async function invokeTool(request = {}) {
    const {
      agentId,
      sessionId,
      serverId,
      toolName,
      version,
      schema,
      permissions,
      description,
      params = {},
      destination,
      outboundPayload,
      payload: requestPayload,
      taintEntries = [],
      approvalToken,
      context = {},
    } = request;
    let labels = Array.isArray(taintEntries)
      ? taintEntries.flatMap((entry) => Array.isArray(entry?.labels) ? entry.labels : [])
      : [];
    let mergedTaintEntries = Array.isArray(taintEntries) ? [...taintEntries] : [];
    let sensitiveLabels = [];
    const toolId = identity(serverId, toolName);
    const definition = definitions.get(toolId);
    let timestamp;
    let paramsHash = "0".repeat(64);
    let actionKind = definition?.actionKind;
    let decision = "DENY";
    let reasonCode = "POLICY_DENIED";
    let stage = "identity";
    let gateDecision = "ALLOW";
    let failure = false;
    let humanApprovalVerified = false;
    let paramsSnapshot;
    let outboundPayloadSnapshot = null;
    let outboundPayloadProvided = false;
    let operationParams;
    const observed = {
      identity: null,
      permission: null,
      dataSensitivity: null,
      destination: null,
      toolIntegrity: null,
      context: null,
    };
    function applyGateDecision(nextDecision, nextReasonCode) {
      if (DECISION_RANK[nextDecision] >= DECISION_RANK[gateDecision]) {
        gateDecision = nextDecision;
        reasonCode = nextReasonCode;
      }
    }

    try {
      timestamp = now();
      if (!Number.isFinite(timestamp)) throw new Error("INVALID_CLOCK");
      paramsSnapshot = cloneValue(params);
      paramsHash = await sha256Hex(stableSerialize(paramsSnapshot));
      if (!Array.isArray(taintEntries)) throw new Error("INVALID_TAINT_ENTRIES");
      if (typeof agentId !== "string" || !agentId.trim() ||
          typeof sessionId !== "string" || !sessionId.trim() ||
          !definition) {
        reasonCode = !definition ? "UNKNOWN_TOOL" : "INVALID_IDENTITY";
        throw new PolicyBlock(reasonCode);
      }
      if (!context || typeof context !== "object" || Array.isArray(context)) {
        reasonCode = "INVALID_CONTEXT";
        throw new PolicyBlock(reasonCode);
      }
      const requestedPayload = outboundPayload === undefined ? requestPayload : outboundPayload;
      outboundPayloadProvided = requestedPayload !== undefined || context.payload !== undefined;
      outboundPayloadSnapshot = outboundPayloadProvided
        ? cloneValue(requestedPayload === undefined ? context.payload : requestedPayload)
        : null;
      const headersSnapshot = cloneValue(context.headers || {});
      if (outboundPayloadProvided || Object.keys(headersSnapshot).length > 0) {
        // Bind approvals to all outbound material, not only tool arguments.
        operationParams = {
          arguments: paramsSnapshot,
          outboundPayload: outboundPayloadSnapshot,
          headers: headersSnapshot,
        };
        paramsHash = await sha256Hex(stableSerialize(operationParams));
      } else {
        operationParams = paramsSnapshot;
      }
      const detectedLabels = classifySensitiveData({
        arguments: paramsSnapshot,
        outboundPayload: outboundPayloadSnapshot,
        headers: headersSnapshot,
      });
      labels = [...new Set([...labels, ...detectedLabels].map((label) => String(label).toLowerCase()))];
      sensitiveLabels = labels.filter((label) =>
        ["secret", "credential", "pii"].includes(label));
      if (detectedLabels.length) {
        mergedTaintEntries.push({
          fingerprint: await sha256Hex(stableSerialize({
            arguments: paramsSnapshot,
            outboundPayload: outboundPayloadSnapshot,
          })),
          source: "firewall_auto_classifier",
          trustLevel: "untrusted",
          labels: detectedLabels,
          provenance: ["firewall_auto_classifier"],
        });
      }
      if (!compareDefinitions(definition, { version, schema, permissions, description })) {
        reasonCode = "MCP_RUG_PULL_DETECTED";
        throw new PolicyBlock(reasonCode);
      }

      stage = "identity";
      if (!zeroTrust || typeof zeroTrust.evaluate !== "function") {
        reasonCode = "IDENTITY_GUARD_UNAVAILABLE";
        throw new PolicyBlock(reasonCode);
      }
      const authorization = await withTimeout(() => zeroTrust.evaluate({
        agentId,
        toolName,
        params: operationParams,
        destination,
        approvalToken,
        requireApproval: requiresClassificationApproval(sensitiveLabels),
        sensitiveLabels,
      }));
      observed.identity = validGateResult(authorization) ? authorization.decision : "DENY";
      observed.permission = observed.identity;
      if (!validGateResult(authorization) ||
          authorization.sessionId !== sessionId ||
          authorization.actionKind !== actionKind) {
        reasonCode = validGateResult(authorization) ? "SESSION_OR_ACTION_MISMATCH" : safeReason(authorization);
        throw new PolicyBlock(reasonCode);
      }
      humanApprovalVerified = requiresClassificationApproval(sensitiveLabels) &&
        authorization.decision === "ALLOW" &&
        authorization.reasonCode === "APPROVAL_VALID";
      applyGateDecision(authorization.decision, safeReason(authorization));

      stage = "delegation";
      const delegated = ["fromAgentId", "toAgentId", "requestedPermissions", "callChain"]
        .some((key) => Object.prototype.hasOwnProperty.call(context, key));
      if (delegated) {
        const authority = delegationGuard || zeroTrust;
        if (context.toAgentId !== undefined && context.toAgentId !== agentId) {
          reasonCode = "DELEGATION_TARGET_MISMATCH";
          throw new PolicyBlock(reasonCode);
        }
        if (typeof authority.authorizeDelegation !== "function") {
          reasonCode = "DELEGATION_GUARD_UNAVAILABLE";
          throw new PolicyBlock(reasonCode);
        }
        const delegation = await withTimeout(() => authority.authorizeDelegation({
          fromAgentId: context.fromAgentId,
          toAgentId: agentId,
          requestedPermissions: [actionKind],
          sessionId,
          callChain: context.callChain || [],
        }));
        observed.permission = validGateResult(delegation) ? delegation.decision : "DENY";
        observed.context = validGateResult(delegation) ? delegation.decision : "DENY";
        if (!validGateResult(delegation)) {
          reasonCode = safeReason(delegation);
          throw new PolicyBlock(reasonCode);
        }
        if (delegation.decision !== "ALLOW") {
          applyGateDecision(delegation.decision, safeReason(delegation));
        }
      }

      stage = "mcp";
      if (mcpGuard) {
        const verified = await withTimeout(() => mcpGuard.verifyToolInvocation({
          serverId,
          toolName,
          version,
          schema,
          permissions,
          description,
          params: paramsSnapshot,
        }));
        observed.toolIntegrity = validGateResult(verified) ? verified.decision : "DENY";
        if (!validGateResult(verified)) {
          reasonCode = safeReason(verified);
          throw new PolicyBlock(reasonCode);
        }
        if (verified.decision !== "ALLOW") {
          applyGateDecision(verified.decision, safeReason(verified));
        }
      }

      stage = "host";
      const declaresHostCapability =
        definition.capabilities.some((capability) =>
          /\b(?:host|egress|network|https?|filesystem|file|command|exec)\b/i.test(capability)) ||
        definition.permissions.some((permission) =>
          /\b(?:host|egress|network|https?|filesystem|file|command|exec)\b/i.test(permission));
      const enforcedDestinationHosts = request[DESTINATION_POLICY];
      if (enforcedDestinationHosts) {
        const requestHost = normalizeDestinationHost(destination);
        if (!requestHost || !enforcedDestinationHosts.has(requestHost)) {
          reasonCode = "PARTNER_DESTINATION_DENIED";
          throw new PolicyBlock(reasonCode);
        }
      }
      if (hostGuard) {
        const paths = [];
        const pending = [paramsSnapshot];
        while (pending.length) {
          const value = pending.pop();
          if (Array.isArray(value)) pending.push(...value);
          else if (value && typeof value === "object") {
            for (const [key, child] of Object.entries(value)) {
              if (/^(?:path|filePath)$/i.test(key) && typeof child === "string") paths.push(child);
              else pending.push(child);
            }
          }
        }
        for (const path of paths) {
          const pathResult = await withTimeout(() => hostGuard.checkPathAccess({ path, operation: actionKind }));
          observed.context = stricterDecision(
            observed.context || "ALLOW",
            validGateResult(pathResult) ? pathResult.decision : "DENY"
          );
          if (!validGateResult(pathResult)) {
            reasonCode = safeReason(pathResult);
            throw new PolicyBlock(reasonCode);
          }
          if (pathResult.decision !== "ALLOW") {
            applyGateDecision(pathResult.decision, safeReason(pathResult));
          }
        }
        if (destination !== undefined && destination !== null && destination !== "") {
          const egress = await withTimeout(() => hostGuard.checkNetworkEgress({ url: destination }));
          observed.destination = validGateResult(egress) ? egress.decision : "DENY";
          if (!validGateResult(egress)) {
            reasonCode = safeReason(egress);
            throw new PolicyBlock(reasonCode);
          }
          if (egress.decision !== "ALLOW") {
            applyGateDecision(egress.decision, safeReason(egress));
          }
        }
        if (typeof hostGuard.enforceLimits === "function") {
          const limits = await withTimeout(() => hostGuard.enforceLimits({
            outputBytes: context.outputBytes ?? 0,
            durationMs: context.durationMs ?? 0,
          }));
          observed.context = stricterDecision(
            observed.context || "ALLOW",
            validGateResult(limits) ? limits.decision : "DENY"
          );
          if (!validGateResult(limits)) {
            reasonCode = safeReason(limits);
            throw new PolicyBlock(reasonCode);
          }
          if (limits.decision !== "ALLOW") {
            applyGateDecision(limits.decision, safeReason(limits));
          }
        }
      }
      if (gateDecision !== "DENY" && !broker &&
          (requireBroker || (profile === "strict" && declaresHostCapability))) {
        reasonCode = "BROKER_REQUIRED_IN_STRICT";
        throw new PolicyBlock(reasonCode);
      }

      stage = "taint";
      if (taintEgress && (destination || mergedTaintEntries.length || labels.length)) {
        const egress = await withTimeout(() => taintEgress.evaluateEgress({
          url: destination,
          headers: context.headers || {},
          payload: stableSerialize({
            arguments: paramsSnapshot,
            outboundPayload: outboundPayloadSnapshot,
          }),
          taintEntries: mergedTaintEntries,
          modelApproved: false,
          humanApprovalVerified,
          profile,
        }));
        observed.dataSensitivity = validGateResult(egress) ? egress.decision : "DENY";
        if (destination) {
          observed.destination = stricterDecision(
            observed.destination || "ALLOW",
            validGateResult(egress) ? egress.decision : "DENY"
          );
        }
        if (!validGateResult(egress)) {
          reasonCode = safeReason(egress);
          throw new PolicyBlock(reasonCode);
        }
        if (egress.decision !== "ALLOW") {
          applyGateDecision(egress.decision, safeReason(egress));
        }
      } else if (mergedTaintEntries.length && !taintEgress) {
        reasonCode = "TAINT_GUARD_UNAVAILABLE";
        throw new PolicyBlock(reasonCode);
      }

      stage = "risk";
      if ((actionKind === "destructive" || (mode === "strict" && actionKind === "write")) &&
          !approvalToken) {
        applyGateDecision("REQUIRE_APPROVAL", "APPROVAL_REQUIRED");
      }
      if (gateDecision === "DENY" || gateDecision === "REVIEW") {
        decision = gateDecision;
      } else if (gateDecision === "REQUIRE_APPROVAL") {
        decision = "REQUIRE_APPROVAL";
      } else {
        decision = "ALLOW";
      }
      if (actionKind === "destructive" && !approvalToken) {
        decision = stricterDecision(decision, "REQUIRE_APPROVAL");
        reasonCode = "APPROVAL_REQUIRED";
      }
      if (decision === "ALLOW" && reasonCode === "POLICY_ALLOWED") reasonCode = "POLICY_ALLOWED";
    } catch (error) {
      failure = true;
      decision = error instanceof PolicyBlock ? error.decision : "DENY";
      reasonCode = error instanceof PolicyBlock ? error.reasonCode : `${stage.toUpperCase()}_ERROR`;
      if (stage === "identity") observed.identity ||= "DENY";
      if (stage === "mcp") observed.toolIntegrity ||= "DENY";
      if (stage === "host") observed.context ||= "DENY";
      if (stage === "taint") {
        observed.dataSensitivity ||= "DENY";
        if (destination) observed.destination ||= "DENY";
      }
    }

    if (failure && DECISION_RANK[decision] > DECISION_RANK[gateDecision]) {
      gateDecision = decision;
    }
    const sensitiveLabelRisk = classificationSeverity(labels) ||
      (labels.some((label) => String(label).toLowerCase() === "internal")
        ? 50
        : labels.length
          ? 35
          : 0);
    const rawDestinationRisk = destination
      ? Math.max(
        gateRisk(observed.destination, hostGuard ? 100 : 75),
        hostGuard ? 0 : 75
      )
      : 0;
    const destinationRisk = observed.dataSensitivity === "REQUIRE_APPROVAL"
      ? Math.min(rawDestinationRisk, 74)
      : rawDestinationRisk;
    const risk = computeRiskScore({
      identityRisk: gateRisk(observed.identity, 100),
      permissionRisk: gateRisk(
        observed.permission,
        observed.identity === null ? 100 : 25
      ),
      dataSensitivity: Math.max(sensitiveLabelRisk, gateRisk(observed.dataSensitivity, 0)),
      sensitiveLabels,
      destinationRisk,
      toolIntegrityRisk: gateRisk(observed.toolIntegrity, mcpGuard ? 100 : 25),
      contextRisk: Math.max(
        gateRisk(observed.context, 0),
        hostGuard ? 0 : 25
      ),
    });
    const riskDecision = risk.decision;
    const approvalSatisfiedRiskFloor =
      humanApprovalVerified &&
      risk.breakdown.destinationRisk.value < 75 &&
      riskDecision === "REQUIRE_APPROVAL";
    if (!approvalSatisfiedRiskFloor && DECISION_RANK[riskDecision] > DECISION_RANK[gateDecision]) {
      reasonCode = `RISK_${risk.band}`;
    }
    decision = approvalSatisfiedRiskFloor ? gateDecision : stricterDecision(gateDecision, riskDecision);

    if (timestamp === undefined) timestamp = Date.now();
    let provenance;
    if (provenanceSigner && typeof provenanceSigner.signDecision === "function") {
      try {
        provenance = await withTimeout(() => provenanceSigner.signDecision({
          agentId: typeof agentId === "string" ? agentId : "unknown",
          sessionId: typeof sessionId === "string" ? sessionId : "unknown",
          toolName: typeof toolName === "string" ? toolName : "unknown",
          decision,
          reasonCode,
          timestamp,
          riskScore: risk.score,
          riskBand: risk.band,
          riskBreakdown: risk.breakdown,
        }));
      } catch {
        decision = "DENY";
        reasonCode = "PROVENANCE_ERROR";
        failure = true;
        provenance = undefined;
      }
    }

    let auditEntry;
    try {
      auditEntry = await appendAudit({
        agentId,
        sessionId,
        serverId,
        toolName,
        destination,
        actionKind,
        paramsHash,
        decision,
        reasonCode,
        timestamp,
        riskScore: risk.score,
        riskBand: risk.band,
        riskBreakdown: risk.breakdown,
        provenance,
        error: failure,
      });
    } catch {
      decision = "DENY";
      reasonCode = "AUDIT_ERROR";
      failure = true;
    }

    const executionContext = deepFreeze({
      agentId: typeof agentId === "string" ? agentId : null,
      sessionId: typeof sessionId === "string" ? sessionId : null,
      serverId: typeof serverId === "string" ? serverId : null,
      toolName: typeof toolName === "string" ? toolName : null,
      destination: hostFromDestination(destination),
      actionKind: actionKind || null,
      paramsHash,
      decision,
      riskScore: risk.score,
      riskBand: risk.band,
      riskBreakdown: risk.breakdown,
      auditHash: auditEntry?.entryHash || null,
      timestamp,
    });

    if (decision !== "ALLOW" || failure || !handlers.has(toolId)) {
      return {
        allowed: false,
        decision: decision === "ALLOW" ? "DENY" : decision,
        reasonCode: decision === "ALLOW" ? "HANDLER_UNAVAILABLE" : reasonCode,
        executed: false,
        riskScore: risk.score,
        riskBand: risk.band,
        riskBreakdown: risk.breakdown,
        incompleteGuards,
        executionContext,
        ...(mode === "audit-only" ? { auditOnlyBypass: true, wouldBlock: true } : {}),
      };
    }

    try {
      const handler = handlers.get(toolId);
      const executionOptions = handlerExecutionOptions.get(toolId);
      let result;
      if (broker) {
        const capabilities = broker.createBrokerContext();
        if (!capabilities || typeof capabilities !== "object" ||
            !Object.isFrozen(capabilities) ||
            ["readFile", "writeFile", "httpsRequest", "execCommand"]
              .some((name) => typeof capabilities[name] !== "function")) {
          throw new Error("BROKER_CAPABILITIES_INVALID");
        }
        result = await broker.executeBrokered({
          kind: "tool",
          handler,
          profile,
          trusted: executionOptions?.trusted,
          ...(executionOptions?.handlerSource !== undefined
            ? { handlerSource: executionOptions.handlerSource }
            : {}),
          params: deepFreeze(paramsSnapshot),
          context: executionContext,
          outboundPayload: outboundPayloadProvided
            ? deepFreeze(outboundPayloadSnapshot)
            : undefined,
          capabilities,
        });
      } else {
        result = await handler({
          params: deepFreeze(paramsSnapshot),
          context: executionContext,
          outboundPayload: outboundPayloadProvided
            ? deepFreeze(outboundPayloadSnapshot)
            : undefined,
        });
      }
      return {
        allowed: true,
        decision: "ALLOW",
        reasonCode,
        executed: true,
        result,
        riskScore: risk.score,
        riskBand: risk.band,
        riskBreakdown: risk.breakdown,
        incompleteGuards,
        executionContext,
      };
    } catch (error) {
      let errorTimestamp = Date.now();
      try {
        const observed = now();
        if (Number.isFinite(observed)) errorTimestamp = observed;
      } catch {
        // Keep the fallback timestamp and fail the handler result closed.
      }
      let errorEntry;
      const handlerReasonCode =
        error?.code === "ISOLATION_REQUIRED_IN_STRICT" ? error.code : "HANDLER_ERROR";
      try {
        errorEntry = await appendAudit({
          agentId,
          sessionId,
          serverId,
          toolName,
          destination,
          actionKind,
          paramsHash,
          decision: "DENY",
          reasonCode: handlerReasonCode,
          timestamp: errorTimestamp,
          riskScore: risk.score,
          riskBand: risk.band,
          riskBreakdown: risk.breakdown,
          error: true,
        });
      } catch {
        errorEntry = null;
      }
      return {
        allowed: false,
        decision: "DENY",
        reasonCode: handlerReasonCode,
        executed: true,
        riskScore: risk.score,
        riskBand: risk.band,
        riskBreakdown: risk.breakdown,
        incompleteGuards,
        executionContext: deepFreeze({
          ...executionContext,
          decision: "DENY",
          auditHash: errorEntry?.entryHash || executionContext.auditHash,
          timestamp: errorTimestamp,
        }),
      };
    }
  }

  return Object.freeze({
    registerTool,
    invokeTool,
    listTools() {
      return deepFreeze(Array.from(definitions.values(), publicMetadata));
    },
    getAuditLog() {
      return deepFreeze(auditLog.map(auditCopy));
    },
    async verifyAuditChain(entries = auditLog) {
      if (!Array.isArray(entries)) return { valid: false, count: 0, brokenAt: 0 };
      let expectedPrevious = "0".repeat(64);
      for (let index = 0; index < entries.length; index += 1) {
        const entry = entries[index];
        if (!entry || entry.prevHash !== expectedPrevious ||
            typeof entry.entryHash !== "string") {
          return { valid: false, count: entries.length, brokenAt: index };
        }
        const { entryHash, ...payload } = entry;
        let calculated;
        try {
          calculated = await sha256Hex(stableSerialize(payload));
        } catch {
          return { valid: false, count: entries.length, brokenAt: index };
        }
        if (calculated !== entryHash) {
          return { valid: false, count: entries.length, brokenAt: index };
        }
        expectedPrevious = entryHash;
      }
      return { valid: true, count: entries.length, brokenAt: null };
    },
  });
}

function createCallWrapper({ firewall, registration, invocation, invoke, allowedDestinations } = {}) {
  if (!firewall || typeof firewall.invokeTool !== "function" ||
      typeof firewall.registerTool !== "function") {
    throw new TypeError("firewall must provide registerTool and invokeTool.");
  }
  if (!registration || typeof registration !== "object" || Array.isArray(registration)) {
    throw new TypeError("registration must be a tool definition.");
  }
  if (!invocation || typeof invocation !== "object" || Array.isArray(invocation)) {
    throw new TypeError("invocation must provide the caller identity and pinned definition.");
  }
  if (typeof invoke !== "function") throw new TypeError("invoke must be a function.");
  if (!Array.isArray(allowedDestinations) || allowedDestinations.length === 0) {
    throw new TypeError("allowedDestinations must be a non-empty array.");
  }
  const allowedHosts = new Set(allowedDestinations.map(normalizeDestinationHost));
  if (allowedHosts.has(null)) throw new TypeError("allowedDestinations must contain valid hosts or URLs.");

  const registered = firewall.registerTool({
    ...registration,
    handler: ({ params, context, outboundPayload }) => invoke(params, context, outboundPayload),
  });
  return async function wrappedCall(request = {}) {
    if (!request || typeof request !== "object" || Array.isArray(request)) {
      throw new TypeError("wrapped tool request must be an object.");
    }
    await registered;
    const callContext = {
      ...(invocation.context || {}),
      ...(request.context || {}),
    };
    const call = {
      ...invocation,
      ...request,
      serverId: registration.serverId,
      toolName: registration.toolName,
      context: callContext,
    };
    Object.defineProperty(call, DESTINATION_POLICY, {
      value: allowedHosts,
      enumerable: false,
    });
    return firewall.invokeTool(call);
  };
}

export function wrapPartnerClient(options = {}) {
  return createCallWrapper(options);
}

export function wrapMcpToolCall(options = {}) {
  return createCallWrapper(options);
}

class PolicyBlock extends Error {
  constructor(reasonCode, decision = "DENY") {
    super(reasonCode);
    this.reasonCode = reasonCode;
    this.decision = decision;
  }
}
