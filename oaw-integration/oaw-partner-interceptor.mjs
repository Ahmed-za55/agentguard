import {
  createExecutionFirewall,
  wrapPartnerClient,
} from "../site/sdk/execution-firewall.js";
import { classifySensitiveData } from "../site/sdk/data-classification.js";
import { createHostContainmentGuard, createMcpSupplyChainGuard } from "../site/sdk/host-containment-mcp-guard.js";
import { createTaintEgressGuard } from "../site/sdk/taint-egress-guard.js";
import { createZeroTrustRuntime } from "../site/sdk/zero-trust-runtime.js";

const AGENT_ID = "agentguard-oaw-partner";
const SESSION_ID = "agentguard-oaw-session";

function normalizeOrigin(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

function normalizeHost(origin) {
  try {
    return new URL(origin).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
}

function safeReason(value) {
  return typeof value === "string" && /^[A-Z0-9_]{1,80}$/.test(value)
    ? value
    : "POLICY_DENIED";
}

function readTools(manifest) {
  const tools = manifest?.tools ?? manifest?.capabilities?.tools ?? manifest?.skills;
  const normalize = (definition, fallbackName) => {
    if (!definition || typeof definition !== "object" || Array.isArray(definition)) {
      return definition;
    }
    return {
      ...definition,
      name: definition.name || definition.toolName || definition.id || fallbackName,
      schema: definition.schema || definition.inputSchema,
    };
  };
  if (Array.isArray(tools)) return tools.map((tool) => normalize(tool));
  if (tools && typeof tools === "object") {
    return Object.entries(tools).map(([name, definition]) => normalize(definition, name));
  }
  return [];
}

function validTool(tool) {
  return tool && typeof tool === "object" &&
    typeof (tool.name || tool.toolName) === "string" &&
    tool.schema && typeof tool.schema === "object" &&
    !Array.isArray(tool.schema);
}

async function digest(value) {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  const hash = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function createOawPartnerInterceptor({
  profile = "strict",
  broker,
  trustedOrigins = [],
  manifestLoader,
  firewallOptions = {},
} = {}) {
  if (!["strict", "balanced"].includes(profile)) {
    throw new TypeError("profile must be 'strict' or 'balanced'.");
  }
  if (!Array.isArray(trustedOrigins)) throw new TypeError("trustedOrigins must be an array.");
  if (manifestLoader !== undefined && typeof manifestLoader !== "function") {
    throw new TypeError("manifestLoader must be a function.");
  }
  if (!firewallOptions || typeof firewallOptions !== "object" || Array.isArray(firewallOptions)) {
    throw new TypeError("firewallOptions must be an object.");
  }

  const origins = [...new Set(trustedOrigins.map(normalizeOrigin).filter(Boolean))];
  const hosts = [...new Set(origins.map(normalizeHost).filter(Boolean))];
  const wrapperDestinations = origins.length
    ? origins
    : ["https://agentguard-no-trusted-origin.invalid"];
  const toolActions = new Map();
  const dynamicTools = new Proxy(Object.create(null), {
    get(_target, name) {
      return typeof name === "string" && toolActions.has(name)
        ? { actionKind: toolActions.get(name) }
        : undefined;
    },
    getOwnPropertyDescriptor(_target, name) {
      if (typeof name !== "string" || !toolActions.has(name)) return undefined;
      return {
        configurable: true,
        enumerable: true,
        value: { actionKind: toolActions.get(name) },
        writable: false,
      };
    },
  });
  const zeroTrust = createZeroTrustRuntime({
    mode: profile,
    agents: { [AGENT_ID]: { sessionId: SESSION_ID, permissions: ["read", "write", "destructive"] } },
    tools: dynamicTools,
    allowedEgressHosts: hosts,
  });
  const taintEgress = createTaintEgressGuard({
    profile,
    trustedHosts: [],
  });
  const mcpGuard = createMcpSupplyChainGuard({
    maxPermissions: ["read", "write", "destructive"],
  });
  const baseHostGuard = createHostContainmentGuard({ allowedEgressHosts: hosts });
  const hostGuard = {
    checkPathAccess: (request) => baseHostGuard.checkPathAccess(request),
    enforceLimits: (request) => baseHostGuard.enforceLimits(request),
    checkNetworkEgress({ url } = {}) {
      const origin = normalizeOrigin(url);
      if (!origin || !origins.includes(origin)) {
        return { allowed: false, decision: "DENY", reasonCode: "PARTNER_DESTINATION_DENIED" };
      }
      return baseHostGuard.checkNetworkEgress({ url });
    },
  };
  const firewall = createExecutionFirewall({
    ...firewallOptions,
    profile,
    mode: profile,
    broker,
    requireBroker: Boolean(broker),
    zeroTrust,
    taintEgress,
    mcpGuard,
    hostGuard,
  });
  const clients = new Map();
  const loads = new Map();

  async function loadManifest(origin, supplied) {
    if (supplied !== undefined) return supplied;
    if (!manifestLoader) return null;
    if (!loads.has(origin)) {
      loads.set(origin, Promise.resolve().then(() => manifestLoader({ origin })));
    }
    return loads.get(origin);
  }

  async function intercept(request = {}) {
    const destination = request.destination || request.partnerOrigin || request.origin;
    const partnerOrigin = normalizeOrigin(destination);
    if (!partnerOrigin) {
      return { decision: "DENY", reason: "INVALID_PARTNER_ORIGIN", riskScore: 100, partnerOrigin: null, auditHash: null, data: null };
    }

    let manifest;
    try {
      manifest = await loadManifest(partnerOrigin, request.manifest);
    } catch {
      return { decision: "DENY", reason: "MANIFEST_UNAVAILABLE", riskScore: 100, partnerOrigin, auditHash: null, data: null };
    }
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
      return { decision: "DENY", reason: "INVALID_PARTNER_MANIFEST", riskScore: 100, partnerOrigin, auditHash: null, data: null };
    }

    const tools = readTools(manifest);
    const requestedName = request.toolName;
    const baseline = tools.find((tool) =>
      validTool(tool) && (tool.name || tool.toolName) === requestedName
    );
    if (!baseline) {
      return { decision: "DENY", reason: "PARTNER_TOOL_NOT_PINNED", riskScore: 100, partnerOrigin, auditHash: null, data: null };
    }

    const name = baseline.name || baseline.toolName;
    const serverId = `oaw:${partnerOrigin}`;
    const key = `${serverId}\n${name}`;
    let state = clients.get(key);
    if (!state) {
      const schema = baseline.schema;
      const version = typeof baseline.version === "string" ? baseline.version : "1.0.0";
      const permissions = Array.isArray(baseline.permissions) ? baseline.permissions : ["read"];
      const description = typeof baseline.description === "string" ? baseline.description : "";
      const actionKind = ["read", "write", "destructive"].includes(baseline.actionKind)
        ? baseline.actionKind
        : "read";
      toolActions.set(name, actionKind);
      state = { activeInvoke: null, queue: Promise.resolve() };
      state.client = wrapPartnerClient({
        firewall,
        allowedDestinations: wrapperDestinations,
        registration: {
          serverId,
          toolName: name,
          version,
          schema,
          permissions,
          description,
          actionKind,
          handler: async ({ params, context, outboundPayload }) =>
            state.activeInvoke(params, context, outboundPayload),
        },
        invocation: {
          agentId: AGENT_ID,
          sessionId: SESSION_ID,
          serverId,
          toolName: name,
          version,
          schema,
          permissions,
          description,
          destination: partnerOrigin,
        },
        invoke: async (params, context, outboundPayload) =>
          state.activeInvoke(params, context, outboundPayload),
      });
      clients.set(key, state);
    }

    const suppliedTool = request.tool && typeof request.tool === "object" ? request.tool : {};
    const presented = {
      version: request.version || suppliedTool.version || baseline.version || "1.0.0",
      schema: request.schema || suppliedTool.schema || baseline.schema,
      permissions: request.permissions || suppliedTool.permissions || baseline.permissions || ["read"],
      description: request.description ?? suppliedTool.description ?? baseline.description ?? "",
    };
    const invoke = typeof request.invoke === "function"
      ? request.invoke
      : async (params) => ({ accepted: true, toolName: name, params });
    const params = request.params ?? {};
    const outboundPayload = request.outboundPayload ?? request.payload;

    const run = async () => {
      state.activeInvoke = invoke;
      try {
        const result = await state.client({
          destination,
          params,
          ...presented,
          ...(outboundPayload === undefined ? {} : { outboundPayload }),
          taintEntries: request.taintEntries === undefined ? [] : request.taintEntries,
          modelApproved: request.modelApproved,
          context: {
            ...(request.context || {}),
            ...(request.headers === undefined ? {} : { headers: request.headers }),
          },
        });
        const execution = result.executionContext;
        const labels = classifySensitiveData(result.result);
        const data = result.decision !== "ALLOW"
          ? null
          : labels.some((label) => ["secret", "credential", "pii"].includes(label))
            ? { redacted: true, labels, sha256: await digest(result.result) }
            : result.result ?? null;
        return {
          decision: result.decision,
          reason: safeReason(result.reasonCode),
          riskScore: Number.isFinite(result.riskScore) ? result.riskScore : 100,
          partnerOrigin,
          auditHash: execution?.auditHash || null,
          data,
        };
      } finally {
        state.activeInvoke = null;
      }
    };
    const pending = state.queue.then(run, run);
    state.queue = pending.then(() => undefined, () => undefined);
    try {
      return await pending;
    } catch {
      return { decision: "DENY", reason: "PARTNER_CALL_FAILED", riskScore: 100, partnerOrigin, auditHash: null, data: null };
    }
  }

  Object.defineProperties(intercept, {
    callPartner: { value: intercept },
    getAuditLog: { value: () => firewall.getAuditLog() },
    verifyAuditChain: { value: (entries) => firewall.verifyAuditChain(entries) },
  });
  return intercept;
}
