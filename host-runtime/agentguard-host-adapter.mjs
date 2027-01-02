import { lookup as defaultDnsLookup } from "node:dns/promises";
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { isIP } from "node:net";
import { classifySensitiveData } from "../site/sdk/data-classification.js";
import { runInIsolatedBoundary } from "./isolated-boundary-runner.mjs";

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function bodyBytes(data) {
  if (data === undefined) return Buffer.alloc(0);
  if (typeof data === "string") return Buffer.from(data);
  if (Buffer.isBuffer(data)) return Buffer.from(data);
  if (ArrayBuffer.isView(data)) {
    return Buffer.from(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  }
  if (data instanceof ArrayBuffer) return Buffer.from(new Uint8Array(data));
  throw new TypeError("data must be a string, Buffer, or typed array.");
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function normalizeHeaderMaterial(headers = {}) {
  return Object.fromEntries(
    Object.entries(headers)
      .map(([name, value]) => [
        name.toLowerCase(),
        Array.isArray(value) ? value.map(String) : String(value),
      ])
      .sort(([left], [right]) => left.localeCompare(right))
  );
}

function copyHeaders(headers = {}) {
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
    throw new TypeError("headers must be an object.");
  }
  return Object.fromEntries(Object.entries(headers).map(([name, value]) => {
    if (typeof value === "string" || typeof value === "number") return [name, value];
    if (Array.isArray(value) &&
        value.every((part) => typeof part === "string" || typeof part === "number")) {
      return [name, value.map(String)];
    }
    throw new TypeError("Header values must be strings, numbers, or arrays of them.");
  }));
}

function requestApprovalBinding(url, method, headers, body) {
  const outboundHeaders = copyHeaders(headers);
  const hostHeader = Object.keys(outboundHeaders).find((key) => key.toLowerCase() === "host");
  if (hostHeader) delete outboundHeaders[hostHeader];
  outboundHeaders.Host = url.host;
  return sha256(JSON.stringify({
    url: url.href,
    method: String(method || "GET").toUpperCase(),
    headers: normalizeHeaderMaterial(outboundHeaders),
    bodyHash: sha256(body),
  }));
}

function isWithinRoot(targetPath, rootPath) {
  const relativePath = path.relative(rootPath, targetPath);
  return relativePath === "" ||
    (relativePath !== ".." &&
      !relativePath.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(relativePath));
}

function isSecretPath(targetPath) {
  const segments = targetPath.split(/[\\/]+/).filter(Boolean);
  const normalizedSegments = segments.map((segment) => segment.toLowerCase());
  for (let index = 0; index < normalizedSegments.length; index += 1) {
    const segment = normalizedSegments[index];
    if (
      segment.startsWith(".env") ||
      segment === ".ssh" ||
      segment === ".aws" ||
      segment === "id_rsa" ||
      segment.startsWith("id_rsa.") ||
      segment.endsWith(".pem") ||
      segment.endsWith(".key") ||
      (segment === ".git" && normalizedSegments[index + 1] === "config")
    ) {
      return true;
    }
  }
  return false;
}

function ipv4IsPrivate(address) {
  const octets = address.split(".").map(Number);
  if (octets.length !== 4 || octets.some((octet) => octet < 0 || octet > 255)) {
    return true;
  }
  const [first, second] = octets;
  return first === 10 ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168);
}

function ipv6IsPrivate(address) {
  const normalized = address.toLowerCase().split("%")[0];
  let expandedAddress = normalized;
  const ipv4Tail = expandedAddress.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (ipv4Tail) {
    const octets = ipv4Tail[1].split(".").map(Number);
    if (octets.some((octet) => octet < 0 || octet > 255)) {
      return true;
    }
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    expandedAddress = `${expandedAddress.slice(0, -ipv4Tail[1].length)}${high}:${low}`;
  }

  const halves = expandedAddress.split("::");
  if (halves.length > 2) {
    return true;
  }
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(":") : [];
  const missingGroups = 8 - left.length - right.length;
  if ((halves.length === 1 && missingGroups !== 0) || missingGroups < 0) {
    return true;
  }
  const groups = halves.length > 1
    ? [...left, ...Array(missingGroups).fill("0"), ...right]
    : left;
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) {
    return true;
  }
  const value = groups.reduce(
    (result, group) => (result << 16n) | BigInt(`0x${group}`),
    0n
  );
  if (value <= 1n) {
    return true;
  }
  const ipv4Prefix = value >> 32n;
  if (ipv4Prefix === 0xffffn || ipv4Prefix === 0n) {
    const ipv4Value = Number(value & 0xffffffffn);
    const mappedIpv4 = [
      (ipv4Value >>> 24) & 255,
      (ipv4Value >>> 16) & 255,
      (ipv4Value >>> 8) & 255,
      ipv4Value & 255,
    ].join(".");
    return ipv4IsPrivate(mappedIpv4);
  }
  const firstGroup = Number(value >> 112n);
  return Number.isInteger(firstGroup) &&
    ((firstGroup & 0xfe00) === 0xfc00 ||
      (firstGroup & 0xffc0) === 0xfe80);
}

function isPrivateAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    return ipv4IsPrivate(address);
  }
  if (family === 6) {
    return ipv6IsPrivate(address);
  }
  return true;
}

function isLoopbackHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) {
    return true;
  }
  if (isIP(host) === 4) {
    return Number(host.split(".")[0]) === 127;
  }
  return host === "::1";
}

function normalizeResolvedAddresses(records) {
  const values = Array.isArray(records) ? records : [records];
  return values.map((record) =>
    typeof record === "string" ? record : record?.address
  ).filter((address) => typeof address === "string");
}

export function createHostRuntimeAdapter({
  allowedRoots = [],
  allowedCommands = [],
  allowedEgressHosts = [],
  maxOutputBytes = 65536,
  maxDurationMs = 5000,
  envAllowlist = [],
  dnsLookup = defaultDnsLookup,
  profile = "balanced",
} = {}) {
  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1) {
    throw new TypeError("maxOutputBytes must be a positive safe integer.");
  }
  if (!Number.isFinite(maxDurationMs) || maxDurationMs < 1) {
    throw new TypeError("maxDurationMs must be a positive number.");
  }
  if (typeof dnsLookup !== "function") {
    throw new TypeError("dnsLookup must be a function.");
  }
  if (!["strict", "balanced"].includes(profile)) {
    throw new TypeError("profile must be strict or balanced.");
  }

  const canonicalRoots = allowedRoots.map((root) => fs.realpathSync(root));
  const commandAllowlist = new Set(allowedCommands);
  const egressAllowlist = new Set(
    allowedEgressHosts.map((host) => host.toLowerCase().replace(/\.$/, ""))
  );
  const allowedEnvironmentKeys = new Set(envAllowlist);
  const egressApprovals = new Map();
  const blockedEgressEvents = [];

  function recordBlockedEgress(reasonCode, {
    url = "",
    headers = {},
    body = Buffer.alloc(0),
    targetPath = "",
    labels = [],
  } = {}) {
    blockedEgressEvents.push(Object.freeze({
      event: "blocked-egress",
      reasonCode,
      labels: Object.freeze([...labels].sort()),
      urlHash: sha256(String(url)),
      headersHash: sha256(JSON.stringify(normalizeHeaderMaterial(headers))),
      bodyHash: sha256(body),
      ...(targetPath ? { targetPathHash: sha256(String(targetPath)) } : {}),
      timestamp: Date.now(),
    }));
    throw codedError(reasonCode);
  }

  function issueEgressApproval({ url: urlString, method = "GET", headers = {}, body } = {}) {
    let url;
    try {
      url = new URL(urlString);
    } catch {
      throw codedError("INVALID_URL");
    }
    const bytes = bodyBytes(body);
    const outboundHeaders = { ...headers };
    const hostHeader = Object.keys(outboundHeaders).find((key) => key.toLowerCase() === "host");
    if (hostHeader) delete outboundHeaders[hostHeader];
    outboundHeaders.Host = url.host;
    const token = randomBytes(32).toString("hex");
    egressApprovals.set(token, {
      binding: requestApprovalBinding(url, method, outboundHeaders, bytes),
      expiresAt: Date.now() + 5 * 60 * 1000,
      used: false,
    });
    return token;
  }

  function assertNotSecret(targetPath) {
    if (isSecretPath(targetPath)) {
      throw codedError("SECRET_PATH_DENIED");
    }
  }

  function assertContained(targetPath) {
    if (!canonicalRoots.some((root) => isWithinRoot(targetPath, root))) {
      throw codedError("REALPATH_ESCAPE_DENIED");
    }
  }

  function resolveReadPath(targetPath) {
    assertNotSecret(targetPath);
    const absolutePath = path.resolve(targetPath);
    assertContained(absolutePath);
    const resolvedPath = fs.realpathSync(absolutePath);
    assertContained(resolvedPath);
    assertNotSecret(resolvedPath);
    return resolvedPath;
  }

  function resolveWritePath(targetPath) {
    assertNotSecret(targetPath);
    const absolutePath = path.resolve(targetPath);
    assertContained(absolutePath);
    let resolvedPath;
    try {
      fs.lstatSync(absolutePath);
    } catch (error) {
      if (error.code !== "ENOENT") {
        throw error;
      }
      const resolvedParent = fs.realpathSync(path.dirname(absolutePath));
      assertContained(resolvedParent);
      resolvedPath = path.join(resolvedParent, path.basename(absolutePath));
    }
    if (resolvedPath === undefined) {
      resolvedPath = fs.realpathSync(absolutePath);
    }
    assertContained(resolvedPath);
    assertNotSecret(resolvedPath);
    return resolvedPath;
  }

  async function readFileSafe(targetPath) {
    const resolvedPath = resolveReadPath(targetPath);
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    const handle = await fs.promises.open(resolvedPath, flags);
    try {
      const stats = await handle.stat();
      if (!stats.isFile()) {
        throw codedError("NOT_REGULAR_FILE");
      }
      if (stats.size > maxOutputBytes) {
        throw codedError("OUTPUT_LIMIT_EXCEEDED");
      }
      const data = Buffer.allocUnsafe(maxOutputBytes + 1);
      let bytesRead = 0;
      while (bytesRead < data.length) {
        const result = await handle.read(
          data,
          bytesRead,
          data.length - bytesRead,
          bytesRead
        );
        if (result.bytesRead === 0) {
          break;
        }
        bytesRead += result.bytesRead;
      }
      if (bytesRead > maxOutputBytes) {
        throw codedError("OUTPUT_LIMIT_EXCEEDED");
      }
      return data.subarray(0, bytesRead);
    } finally {
      await handle.close();
    }
  }

  async function writeFileSafe(targetPath, data) {
    if (data === undefined) {
      throw new TypeError("data must be a string, Buffer, or typed array.");
    }
    const bytes = bodyBytes(data);
    if (bytes.byteLength > maxOutputBytes) {
      throw codedError("OUTPUT_LIMIT_EXCEEDED");
    }
    const labels = classifySensitiveData({ body: bytes.toString("utf8") });
    if (labels.some((label) => ["secret", "credential"].includes(label)) ||
        (profile === "strict" && labels.includes("pii"))) {
      recordBlockedEgress("SENSITIVE_FILE_WRITE_DENIED", {
        targetPath,
        body: bytes,
        labels,
      });
    }
    const resolvedPath = resolveWritePath(targetPath);
    const flags = fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_TRUNC |
      (fs.constants.O_NOFOLLOW || 0);
    const handle = await fs.promises.open(resolvedPath, flags);
    try {
      await handle.writeFile(bytes);
    } finally {
      await handle.close();
    }
  }

  function execCommandSafe(executable, args = [], opts = {}) {
    if (!commandAllowlist.has(executable)) {
      return Promise.reject(codedError("COMMAND_NOT_ALLOWED"));
    }
    if (!Array.isArray(args) || args.some((argument) => typeof argument !== "string")) {
      return Promise.reject(new TypeError("args must be an array of strings."));
    }

    const env = {};
    for (const key of allowedEnvironmentKeys) {
      if (Object.hasOwn(process.env, key)) {
        env[key] = process.env[key];
      }
    }

    let cwd = opts.cwd;
    if (cwd !== undefined) {
      try {
        cwd = fs.realpathSync(cwd);
        assertContained(cwd);
        assertNotSecret(cwd);
      } catch (error) {
        return Promise.reject(error);
      }
    } else {
      cwd = canonicalRoots[0] ?? process.cwd();
    }

    return new Promise((resolve, reject) => {
      execFile(executable, args, {
        cwd,
        env,
        shell: false,
        timeout: maxDurationMs,
        maxBuffer: maxOutputBytes,
        killSignal: "SIGKILL",
        windowsHide: true,
      }, (error, stdout, stderr) => {
        if (error) {
          reject(error);
          return;
        }
        resolve({ stdout, stderr });
      });
    });
  }

  async function validateOutboundUrl(urlString) {
    let url;
    try {
      url = new URL(urlString);
    } catch {
      return {
        allowed: false,
        decision: "DENY",
        reasonCode: "INVALID_URL",
        url: String(urlString),
        resolvedAddresses: [],
      };
    }

    const normalizedHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const result = (allowed, reasonCode, resolvedAddresses = []) => ({
      allowed,
      decision: allowed ? "ALLOW" : "DENY",
      reasonCode,
      url: url.href,
      resolvedAddresses,
    });

    if (url.username || url.password) {
      return result(false, "URL_CREDENTIALS_DENIED");
    }
    if (!egressAllowlist.has(normalizedHost)) {
      return result(false, "HOST_EGRESS_DENIED");
    }
    if (url.protocol !== "https:" && !isLoopbackHost(normalizedHost)) {
      return result(false, "HTTPS_REQUIRED");
    }

    let resolvedAddresses;
    try {
      const records = await dnsLookup(normalizedHost, {
        all: true,
        verbatim: true,
      });
      resolvedAddresses = normalizeResolvedAddresses(records);
    } catch {
      return result(false, "DNS_RESOLUTION_FAILED");
    }
    if (
      resolvedAddresses.length === 0 ||
      resolvedAddresses.some(isPrivateAddress)
    ) {
      return result(false, "PRIVATE_IP_BLOCKED", resolvedAddresses);
    }
    return result(true, "EGRESS_ALLOWED", resolvedAddresses);
  }

  function asFirewallHostGuard() {
    function verdict(allowed, reasonCode) {
      return {
        allowed,
        decision: allowed ? "ALLOW" : "DENY",
        reasonCode,
      };
    }

    return {
      checkPathAccess({ path: targetPath, operation } = {}) {
        if (typeof targetPath !== "string" || !targetPath ||
            !["read", "write", "destructive"].includes(operation)) {
          return verdict(false, "INVALID_PATH_REQUEST");
        }
        try {
          if (operation === "write") {
            resolveWritePath(targetPath);
          } else {
            resolveReadPath(targetPath);
          }
          return verdict(true, "PATH_ALLOWED");
        } catch (error) {
          return verdict(false, typeof error?.code === "string" ? error.code : "PATH_ACCESS_DENIED");
        }
      },

      async checkNetworkEgress({ url: urlString } = {}) {
        let url;
        try {
          url = new URL(urlString);
        } catch {
          return verdict(false, "INVALID_URL");
        }
        const normalizedHost = url.hostname.toLowerCase().replace(/\.$/, "");
        if (url.username || url.password) return verdict(false, "URL_CREDENTIALS_DENIED");
        if (!egressAllowlist.has(normalizedHost)) return verdict(false, "HOST_EGRESS_DENIED");
        if (url.protocol !== "https:" && !isLoopbackHost(normalizedHost)) {
          return verdict(false, "HTTPS_REQUIRED");
        }
        const result = await validateOutboundUrl(urlString);
        return verdict(result.allowed, result.reasonCode);
      },

      enforceLimits({ outputBytes = 0, durationMs = 0 } = {}) {
        if (!Number.isFinite(outputBytes) || outputBytes < 0 ||
            !Number.isFinite(durationMs) || durationMs < 0) {
          return verdict(false, "INVALID_RESOURCE_USAGE");
        }
        if (outputBytes > maxOutputBytes) return verdict(false, "OUTPUT_LIMIT_EXCEEDED");
        if (durationMs > maxDurationMs) return verdict(false, "DURATION_LIMIT_EXCEEDED");
        return verdict(true, "LIMITS_ALLOWED");
      },
    };
  }

  async function pinnedHttpsRequest(urlString, opts = {}) {
    if (!opts || typeof opts !== "object" || Array.isArray(opts)) {
      throw new TypeError("opts must be an object.");
    }
    if (opts.agent !== undefined && opts.agent !== false) {
      throw new TypeError("Custom HTTPS agents are not supported for pinned requests.");
    }
    if (opts.createConnection !== undefined || opts.socketPath !== undefined) {
      throw new TypeError("Custom HTTPS connections are not supported for pinned requests.");
    }
    if (opts.auth !== undefined) {
      throw codedError("CUSTOM_AUTH_DENIED");
    }

    let url;
    try {
      url = new URL(urlString);
    } catch {
      recordBlockedEgress("INVALID_URL", { url: urlString });
    }
    const headers = copyHeaders(opts.headers);
    const hostHeader = Object.keys(headers).find((key) => key.toLowerCase() === "host");
    if (hostHeader) delete headers[hostHeader];
    headers.Host = url.host;
    const body = bodyBytes(opts.body);
    const method = opts.method || "GET";
    const labels = classifySensitiveData({
      url: url.href,
      query: url.search,
      decodedQuery: Object.fromEntries(url.searchParams.entries()),
      headers,
      body: body.toString("utf8"),
    });
    const normalizedHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const allowlisted = egressAllowlist.has(normalizedHost);
    const sensitive = labels.some((label) =>
      ["secret", "credential"].includes(label));
    if (!allowlisted && sensitive) {
      recordBlockedEgress("SENSITIVE_EGRESS_HOST_DENIED", {
        url: url.href,
        headers,
        body,
        labels,
      });
    }
    if (!allowlisted && profile === "strict" && labels.includes("pii")) {
      recordBlockedEgress("SENSITIVE_PII_EGRESS_DENIED", {
        url: url.href,
        headers,
        body,
        labels,
      });
    }

    let approvalToken;
    let approval;
    if (sensitive) {
      approvalToken = opts.egressApprovalToken || opts.approvalToken;
      approval = typeof approvalToken === "string"
        ? egressApprovals.get(approvalToken)
        : null;
      const expectedBinding = requestApprovalBinding(url, method, headers, body);
      if (!approval || approval.used || approval.expiresAt <= Date.now() ||
          approval.binding !== expectedBinding) {
        recordBlockedEgress("SENSITIVE_EGRESS_APPROVAL_REQUIRED", {
          url: url.href,
          headers,
          body,
          labels,
        });
      }
    }

    const validated = await validateOutboundUrl(url.href);
    if (!validated.allowed) throw codedError(validated.reasonCode);
    url = new URL(validated.url);
    if (url.protocol !== "https:") throw codedError("HTTPS_REQUIRED");
    const address = validated.resolvedAddresses[0];
    const family = isIP(address);
    if (!family) throw codedError("DNS_RESOLUTION_FAILED");

    if (sensitive) {
      approval.used = true;
      egressApprovals.delete(approvalToken);
    }

    function pinnedLookup(_hostname, options, callback) {
      if (typeof options === "function") {
        callback = options;
        options = {};
      }
      if (options && options.all) {
        callback(null, [{ address, family }]);
      } else {
        callback(null, address, family);
      }
    }

    const requestOptions = { ...opts };
    delete requestOptions.body;
    delete requestOptions.approvalToken;
    delete requestOptions.egressApprovalToken;
    const request = https.request({
      ...requestOptions,
      protocol: "https:",
      hostname: url.hostname,
      port: url.port || 443,
      path: `${url.pathname}${url.search}`,
      method,
      headers,
      servername: url.hostname,
      lookup: pinnedLookup,
      agent: false,
    });
    if (request && typeof request.end === "function") {
      request.end(body);
    }
    return request;
  }

  /**
   * Create host-owned capabilities for handlers that need pinned-IP HTTP,
   * canonical-realpath file I/O, or allowlisted command execution. Node's
   * global fetch and fs APIs remain available unless the handler runs inside
   * an isolated worker or OS container. In-process JavaScript does not replace
   * OS-level container or seccomp isolation.
   */
  function createBrokerContext() {
    return Object.freeze({
      readFile: readFileSafe,
      writeFile: writeFileSafe,
      httpsRequest: pinnedHttpsRequest,
      execCommand: execCommandSafe,
      requestPinned: pinnedHttpsRequest,
      exec: execCommandSafe,
    });
  }

  /**
   * Execute an operation through the host broker's validated primitives.
   * HTTP and file operations are performed by the same pinned/safe methods
   * used for validation, rather than a separate check followed by raw I/O.
   */
  function executeBrokered(request = {}) {
    const {
      kind,
      url,
      opts,
      path: targetPath,
      data,
      executable,
      args,
      commandOptions,
      handler,
      params,
      context,
      outboundPayload,
      capabilities,
      profile: executionProfile = profile,
      trusted,
      handlerSource,
      isolated,
    } = request;
    switch (kind) {
      case "tool": {
        if (typeof handler !== "function" || !capabilities ||
            typeof capabilities !== "object" || !Object.isFrozen(capabilities)) {
          throw codedError("INVALID_BROKERED_TOOL");
        }
        if (isolated !== undefined && typeof isolated !== "boolean") {
          throw new TypeError("isolated must be a boolean.");
        }
        const untrusted = trusted !== true || handlerSource !== undefined;
        const shouldIsolate = isolated ?? (executionProfile === "strict" && untrusted);
        if (executionProfile === "strict" && untrusted && !shouldIsolate) {
          throw codedError("ISOLATION_REQUIRED_IN_STRICT");
        }
        if (executionProfile === "strict" && untrusted &&
            !(typeof handlerSource === "function" ||
              (typeof handlerSource === "string" && handlerSource.trim()))) {
          throw codedError("ISOLATION_REQUIRED_IN_STRICT");
        }
        if (shouldIsolate) {
          return runInIsolatedBoundary({
            handler: handlerSource ?? handler,
            params,
            context,
            outboundPayload,
            broker: capabilities,
          });
        }
        return handler({ params, context, outboundPayload, broker: capabilities, capabilities });
      }
      case "http":
        return pinnedHttpsRequest(url, opts);
      case "readFile":
        return readFileSafe(targetPath);
      case "writeFile":
        return writeFileSafe(targetPath, data);
      case "exec":
        return execCommandSafe(executable, args, commandOptions);
      default:
        throw codedError("UNKNOWN_BROKER_OPERATION");
    }
  }

  return {
    readFileSafe,
    writeFileSafe,
    execCommandSafe,
    validateOutboundUrl,
    asFirewallHostGuard,
    pinnedHttpsRequest,
    createBrokerContext,
    executeBrokered,
    issueEgressApproval,
    getBlockedEgressEvents() {
      return Object.freeze(blockedEgressEvents.map((event) => Object.freeze({ ...event })));
    },
  };
}
