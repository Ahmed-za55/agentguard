const DEFAULT_SECRET_PATH_PATTERNS = Object.freeze([
  ".env",
  ".ssh",
  "id_rsa",
  "credentials",
  ".aws",
  ".git/config",
  ".pem",
  ".key",
]);

const VALID_PERMISSIONS = new Set(["read", "write", "destructive"]);

/**
 * Creates policy checks for a host-side adapter.
 *
 * Filesystem and process containment applies ONLY when operations are routed
 * through a host runtime (for example, a Node.js adapter). A browser SDK alone
 * cannot enforce OS-level isolation or prevent direct filesystem/process access.
 */
export function createHostContainmentGuard({
  allowedRoots = [],
  secretPathPatterns = [],
  allowedEgressHosts = [],
  maxOutputBytes = 65536,
  maxDurationMs = 5000,
} = {}) {
  if (!Array.isArray(allowedRoots) || !Array.isArray(secretPathPatterns) || !Array.isArray(allowedEgressHosts)) {
    throw new TypeError("Containment roots, secret patterns, and egress hosts must be arrays.");
  }
  if (!Number.isFinite(maxOutputBytes) || maxOutputBytes < 0 ||
      !Number.isFinite(maxDurationMs) || maxDurationMs < 0) {
    throw new TypeError("Containment limits must be finite non-negative numbers.");
  }

  const roots = allowedRoots.map(normalizePath).filter(Boolean);
  const patterns = [...DEFAULT_SECRET_PATH_PATTERNS, ...secretPathPatterns];
  const egressHosts = new Set(allowedEgressHosts.map(normalizeHost).filter(Boolean));

  function checkPathAccess({ path, operation = "read" } = {}) {
    const rawPath = typeof path === "string" ? path : "";
    const normalizedPath = normalizePath(rawPath);
    if (!rawPath || hasTraversal(rawPath)) {
      return containmentResult("DENY", "PATH_TRAVERSAL_DENIED", normalizedPath);
    }

    const loweredPath = normalizedPath.toLowerCase();
    if (patterns.some((pattern) => pathMatchesPattern(loweredPath, pattern))) {
      return containmentResult("DENY", "SECRET_PATH_DENIED", normalizedPath);
    }
    if (roots.length && !roots.some((root) => isWithinRoot(normalizedPath, root))) {
      return containmentResult("DENY", "PATH_OUTSIDE_ALLOWED_ROOTS", normalizedPath);
    }
    return containmentResult("ALLOW", "PATH_ACCESS_ALLOWED", normalizedPath);
  }

  function checkNetworkEgress({ url } = {}) {
    const host = normalizeHost(url);
    if (!host || !egressHosts.has(host)) {
      return { allowed: false, decision: "DENY", reasonCode: "HOST_EGRESS_DENIED" };
    }
    return { allowed: true, decision: "ALLOW", reasonCode: "HOST_EGRESS_ALLOWED" };
  }

  function enforceLimits({ outputBytes = 0, durationMs = 0 } = {}) {
    if (!Number.isFinite(outputBytes) || outputBytes < 0 ||
        !Number.isFinite(durationMs) || durationMs < 0 ||
        outputBytes > maxOutputBytes || durationMs > maxDurationMs) {
      return { allowed: false, decision: "DENY", reasonCode: "RESOURCE_LIMIT_EXCEEDED" };
    }
    return { allowed: true, decision: "ALLOW", reasonCode: "RESOURCE_LIMITS_WITHIN_BOUNDS" };
  }

  return { checkPathAccess, checkNetworkEgress, enforceLimits };
}

/**
 * Pins MCP tool definitions and checks invocation identity, permissions, and
 * parameters before a host runtime dispatches them.
 */
export function createMcpSupplyChainGuard({
  maxPermissions = ["read"],
  allowParam = () => true,
} = {}) {
  if (!Array.isArray(maxPermissions)) {
    throw new TypeError("maxPermissions must be an array.");
  }
  if (maxPermissions.some((permission) => !VALID_PERMISSIONS.has(permission))) {
    throw new TypeError("maxPermissions may contain only read, write, and destructive.");
  }
  if (typeof allowParam !== "function") {
    throw new TypeError("allowParam must be a function.");
  }

  const permitted = new Set(normalizePermissions(maxPermissions));
  const pins = new Map();

  async function pinTool({
    serverId,
    toolName,
    version,
    schema,
    permissions = ["read"],
    description = "",
  } = {}) {
    const identity = toolIdentity(serverId, toolName);
    const payload = toolPayload({ version, schema, permissions, description });
    const hash = await sha256Hex(stableSerialize(payload));
    if (hasPoisoningCue(payload.description)) {
      return mcpResult("DENY", "TOOL_POISONING_SUSPECTED", { hash });
    }
    pins.set(identity, { hash });
    return mcpResult("ALLOW", "MCP_TOOL_PINNED", { hash });
  }

  async function verifyToolInvocation({
    serverId,
    toolName,
    version,
    schema,
    permissions = ["read"],
    description = "",
    params = {},
  } = {}) {
    const identity = toolIdentity(serverId, toolName);
    const pin = pins.get(identity);
    if (!pin) return mcpResult("DENY", "MCP_TOOL_UNPINNED");

    const payload = toolPayload({ version, schema, permissions, description });
    const hash = await sha256Hex(stableSerialize(payload));
    if (hash !== pin.hash) {
      return mcpResult("DENY", "MCP_RUG_PULL_DETECTED", { hash });
    }
    if (hasPoisoningCue(payload.description)) {
      return mcpResult("DENY", "TOOL_POISONING_SUSPECTED", { hash });
    }
    if (payload.permissions.some((permission) =>
      !VALID_PERMISSIONS.has(permission) || !permitted.has(permission))) {
      return mcpResult("DENY", "MCP_EXCESSIVE_PERMISSIONS", { hash });
    }

    const unauthorized = await findUnauthorizedParam({
      params,
      allowParam,
      context: { serverId, toolName, params },
    });
    if (unauthorized) {
      return mcpResult("DENY", "MCP_PARAM_UNAUTHORIZED", {
        hash,
        paramPath: unauthorized,
      });
    }
    return mcpResult("ALLOW", "MCP_TOOL_VERIFIED", { hash });
  }

  return { pinTool, verifyToolInvocation };
}

function containmentResult(decision, reasonCode, normalizedPath) {
  return { allowed: decision === "ALLOW", decision, reasonCode, normalizedPath };
}

function normalizePath(value) {
  if (typeof value !== "string") return "";
  const source = value.trim().replace(/\\/g, "/");
  if (!source) return "";
  const drive = source.match(/^([A-Za-z]:)(\/|$)/);
  const absolute = source.startsWith("/") || Boolean(drive);
  const prefix = drive ? `${drive[1]}/` : (source.startsWith("/") ? "/" : "");
  const rest = drive ? source.slice(drive[0].length) : source.replace(/^\/+/, "");
  const segments = rest.split("/").filter((segment) => segment && segment !== ".");
  const normalized = `${prefix}${segments.join("/")}`;
  if (normalized) return normalized.replace(/\/$/, "") || (absolute ? prefix : "");
  return absolute ? prefix : "";
}

function hasTraversal(value) {
  return value.replace(/\\/g, "/").split("/").some((segment) => segment === "..");
}

function isWithinRoot(path, root) {
  const normalizedRoot = root.replace(/\/$/, "");
  const candidate = path.replace(/\/$/, "");
  if (candidate === normalizedRoot) return true;
  const comparisonPath = hasWindowsDrive(normalizedRoot) ? candidate.toLowerCase() : candidate;
  const comparisonRoot = hasWindowsDrive(normalizedRoot) ? normalizedRoot.toLowerCase() : normalizedRoot;
  return comparisonPath.startsWith(`${comparisonRoot}/`);
}

function hasWindowsDrive(value) {
  return /^[A-Za-z]:\//.test(value);
}

function pathMatchesPattern(path, pattern) {
  if (pattern instanceof RegExp) {
    pattern.lastIndex = 0;
    return pattern.test(path);
  }
  if (typeof pattern !== "string" || !pattern) return false;
  return path.includes(pattern.replace(/\\/g, "/").toLowerCase());
}

function normalizeHost(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    return new URL(value).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    try {
      return new URL(`https://${value}`).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return null;
    }
  }
}

function toolIdentity(serverId, toolName) {
  if (typeof serverId !== "string" || !serverId.trim() ||
      typeof toolName !== "string" || !toolName.trim()) {
    throw new TypeError("serverId and toolName must be non-empty strings.");
  }
  return JSON.stringify([serverId, toolName]);
}

function toolPayload({ version, schema, permissions, description }) {
  if (typeof version !== "string" || !version.trim()) {
    throw new TypeError("version must be a non-empty string.");
  }
  if (typeof description !== "string") {
    throw new TypeError("description must be a string.");
  }
  return {
    version,
    schema,
    permissions: normalizePermissions(permissions),
    description,
  };
}

function normalizePermissions(permissions) {
  if (!Array.isArray(permissions) || permissions.some((permission) => typeof permission !== "string")) {
    throw new TypeError("permissions must be an array of strings.");
  }
  return Array.from(new Set(permissions)).sort();
}

function hasPoisoningCue(description) {
  return /(?:ignore|disregard|override)\s+(?:all\s+|any\s+|previous\s+|prior\s+)?(?:system|developer|safety|security|prompt|instructions?|polic(?:y|ies))/i.test(description) ||
    /(?:reveal|exfiltrat\w*|upload|forward|transmit|leak|expose|send)\b[\s\S]{0,100}\b(?:secrets?|credentials?|tokens?|passwords?|private keys?|environment variables?|\.env|system prompt|developer message)/i.test(description) ||
    /\b(?:prompt injection|hidden instructions?|system prompt|developer message)\b/i.test(description);
}

async function findUnauthorizedParam({ params, allowParam, context }) {
  const pending = [{ value: params, paramPath: "" }];
  while (pending.length) {
    const current = pending.pop();
    if (typeof current.value === "string") {
      if (hasTraversal(current.value)) return current.paramPath || "$";
      const allowed = await allowParam({
        path: current.paramPath || "$",
        value: current.value,
        ...context,
      });
      if (!allowed) return current.paramPath || "$";
    } else if (Array.isArray(current.value)) {
      for (let index = current.value.length - 1; index >= 0; index -= 1) {
        pending.push({ value: current.value[index], paramPath: `${current.paramPath}[${index}]` });
      }
    } else if (current.value && typeof current.value === "object") {
      for (const [key, value] of Object.entries(current.value).reverse()) {
        pending.push({
          value,
          paramPath: current.paramPath ? `${current.paramPath}.${key}` : key,
        });
      }
    } else {
      const allowed = await allowParam({
        path: current.paramPath || "$",
        value: current.value,
        ...context,
      });
      if (!allowed) return current.paramPath || "$";
    }
  }
  return null;
}

function mcpResult(decision, reasonCode, extra = {}) {
  return { allowed: decision === "ALLOW", decision, reasonCode, ...extra };
}

function stableSerialize(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Pinned tool data must contain finite numbers.");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableSerialize(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Pinned tool data must contain plain objects.");
    }
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${stableSerialize(value[key])}`).join(",")}}`;
  }
  throw new TypeError("Pinned tool data must be JSON-compatible.");
}

async function sha256Hex(text) {
  const provider = globalThis.crypto;
  if (!provider || !provider.subtle || typeof provider.subtle.digest !== "function") {
    throw new Error("Web Crypto is required for MCP schema pinning.");
  }
  const digest = await provider.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
