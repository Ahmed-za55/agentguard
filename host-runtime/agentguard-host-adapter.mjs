import { lookup as defaultDnsLookup } from "node:dns/promises";
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { isIP } from "node:net";

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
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

  const canonicalRoots = allowedRoots.map((root) => fs.realpathSync(root));
  const commandAllowlist = new Set(allowedCommands);
  const egressAllowlist = new Set(
    allowedEgressHosts.map((host) => host.toLowerCase().replace(/\.$/, ""))
  );
  const allowedEnvironmentKeys = new Set(envAllowlist);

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
    const dataBytes = typeof data === "string"
      ? Buffer.byteLength(data)
      : ArrayBuffer.isView(data)
        ? data.byteLength
        : null;
    if (dataBytes === null) {
      throw new TypeError("data must be a string, Buffer, or typed array.");
    }
    if (dataBytes > maxOutputBytes) {
      throw codedError("OUTPUT_LIMIT_EXCEEDED");
    }
    const resolvedPath = resolveWritePath(targetPath);
    const flags = fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_TRUNC |
      (fs.constants.O_NOFOLLOW || 0);
    const handle = await fs.promises.open(resolvedPath, flags);
    try {
      await handle.writeFile(data);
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

  return {
    readFileSafe,
    writeFileSafe,
    execCommandSafe,
    validateOutboundUrl,
  };
}
