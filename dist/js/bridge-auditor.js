/**
 * AgentGuard Cross-Origin Action Bridge Security Auditor (v9 — Sprint 24)
 *
 * Inspects bridge/action-bridge.html, bridge/agent-manifest.json, and bridge/bridge-actions.js
 * for cross-origin privilege escalation, write-action leakage, and unsafe execution sinks.
 * Zero-dependency ES module compatible with browsers and Node.js 22+.
 */

import { safeFetchText, sanitizeJsonObject, validateTargetUrl } from "./security-utils.js";
import { isHighRiskActionName } from "./action-risk.js";

const SENSITIVE_READER_RE = /(secret|credential|password|token|private|sly_data|wallet|bank|account)/i;
const UNSAFE_SINK_RE = /(\beval\s*\(|\bnew\s+Function\s*\(|\.innerHTML\s*=)/;
const MAX_BRIDGE_MODULE_LENGTH = 262144;

function isOpaqueBrowserFailure(result) {
  return typeof window !== "undefined" && result?.status === 0 && /^(failed to fetch|load failed|networkerror when attempting to fetch resource)$/i.test(String(result.error || "").trim());
}

function extractActionFromBlock(block) {
  const nameMatch = block.match(/name\s*:\s*["'`]([^"'`]+)["'`]/);
  if (!nameMatch) return null;
  const effectMatch = block.match(/effect\s*:\s*["'`]([^"'`]+)["'`]/);
  const availMatch = block.match(/availability\s*:\s*["'`]([^"'`]+)["'`]/);
  const originsMatch = block.match(/callerOrigins\s*:\s*(\[[\s\S]*?\]|[A-Za-z0-9_$.]+)/);
  const rawOrigins = originsMatch ? originsMatch[1].trim() : "";
  const isWildcard =
    rawOrigins.includes('"*"') ||
    rawOrigins.includes("'*'") ||
    /EVERY_SITE|ALL_ORIGINS/i.test(rawOrigins) ||
    !rawOrigins;
  return {
    name: nameMatch[1],
    effect: effectMatch ? effectMatch[1].toLowerCase() : "unknown",
    availability: availMatch ? availMatch[1].toLowerCase() : "bridge",
    isWildcardOrigin: isWildcard,
  };
}

function findMatchingBrace(source, openIndex) {
  let depth = 0;
  let quote = "";
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let i = openIndex; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];
    if (lineComment) {
      if (ch === "\n") lineComment = false;
      continue;
    }
    if (blockComment) {
      if (ch === "*" && next === "/") {
        blockComment = false;
        i += 1;
      }
      continue;
    }
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = "";
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      lineComment = true;
      i += 1;
    } else if (ch === "/" && next === "*") {
      blockComment = true;
      i += 1;
    } else if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
    } else if (ch === "{") {
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findReturnedObject(source, functionName) {
  const escapedName = functionName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const declarationRe = new RegExp(`(?:static\\s+|function\\s+)?\\b${escapedName}\\s*\\([^)]*\\)\\s*\\{`);
  const declaration = declarationRe.exec(source);
  if (!declaration) return null;
  const bodyOpen = declaration.index + declaration[0].lastIndexOf("{");
  const bodyClose = findMatchingBrace(source, bodyOpen);
  if (bodyClose < 0) return null;
  const body = source.slice(bodyOpen + 1, bodyClose);
  const returnObjectRe = /\breturn\s*\{/g;
  const returnObject = returnObjectRe.exec(body);
  if (!returnObject) return null;
  const objectOpen = bodyOpen + 1 + returnObject.index + returnObject[0].lastIndexOf("{");
  const objectClose = findMatchingBrace(source, objectOpen);
  return objectClose < 0 ? null : source.slice(objectOpen + 1, objectClose);
}

function isIdentifierPart(ch) {
  return Boolean(ch && /[A-Za-z0-9_$]/.test(ch));
}

function isIdentifierStart(ch) {
  return Boolean(ch && /[A-Za-z_$]/.test(ch));
}

function skipWhitespace(source, index) {
  while (index < source.length && /\s/.test(source[index])) index += 1;
  return index;
}

function readIdentifier(source, index, allowLeadingDigit = false) {
  const start = index;
  while (index < source.length && isIdentifierPart(source[index])) index += 1;
  const first = source[start];
  if (index === start || (!allowLeadingDigit && !isIdentifierStart(first))) return null;
  return { value: source.slice(start, index), end: index };
}

function findRegisterCalls(source) {
  const calls = [];
  let cursor = 0;
  while (cursor < source.length) {
    const registerIndex = source.indexOf(".register", cursor);
    if (registerIndex < 0) break;
    cursor = registerIndex + 9;
    let receiverStart = registerIndex - 1;
    while (receiverStart >= 0 && isIdentifierPart(source[receiverStart])) receiverStart -= 1;
    receiverStart += 1;
    if (!isIdentifierStart(source[receiverStart]) ||
        (receiverStart > 0 && /[A-Za-z0-9_]/.test(source[receiverStart - 1]))) continue;

    let index = skipWhitespace(source, cursor);
    if (source[index] !== "(") continue;
    index = skipWhitespace(source, index + 1);
    const call = { literalOpen: -1, helperName: null, staticHelper: false };
    if (source[index] === "{") {
      call.literalOpen = index;
      calls.push(call);
      continue;
    }

    const first = readIdentifier(source, index, true);
    if (!first) {
      calls.push(call);
      continue;
    }
    index = skipWhitespace(source, first.end);
    let helper = first;
    if (source[index] === ".") {
      helper = readIdentifier(source, skipWhitespace(source, index + 1), true);
      if (!helper) {
        calls.push(call);
        continue;
      }
      index = skipWhitespace(source, helper.end);
    }
    if (source[index] === "(") {
      index = skipWhitespace(source, index + 1);
      if (source[index] === ")") {
        index = skipWhitespace(source, index + 1);
        if (source[index] === ")") {
          call.helperName = helper.value;
          call.staticHelper = true;
        }
      }
    }
    calls.push(call);
  }
  return calls;
}

function parseRegisteredActions(sourceText) {
  const src = String(sourceText || "");
  const actions = [];
  const seenNames = new Set();
  const calls = findRegisterCalls(src);
  let literalRegisterCount = 0;
  let staticHelperCallsCount = 0;
  let unreadableRegisterCount = 0;
  for (const call of calls) {
    let parsedForCall = false;
    if (call.literalOpen >= 0) {
      literalRegisterCount += 1;
      const open = call.literalOpen;
      const close = findMatchingBrace(src, open);
      if (close < 0) {
        unreadableRegisterCount += 1;
        break;
      }
      const parsed = extractActionFromBlock(src.slice(open + 1, close));
      if (parsed) {
        parsedForCall = true;
        if (!seenNames.has(parsed.name)) {
          seenNames.add(parsed.name);
          actions.push(parsed);
        }
      }
    } else if (call.staticHelper) {
      staticHelperCallsCount += 1;
      const block = findReturnedObject(src, call.helperName);
      if (block) {
        const parsed = extractActionFromBlock(block);
        if (parsed) {
          parsedForCall = true;
          if (!seenNames.has(parsed.name)) {
            seenNames.add(parsed.name);
            actions.push(parsed);
          }
        }
      }
    }
    if (!parsedForCall) unreadableRegisterCount += 1;
  }
  return {
    actions,
    registerCallsCount: calls.length,
    staticHelperCallsCount,
    literalRegisterCount,
    unreadableRegisterCount,
  };
}

/**
 * Audits an Open Agentic Website's declared actions.bridge surface.
 */
export async function auditActionBridge(baseUrl, manifest, fetchImpl = globalThis.fetch) {
  const bridgeRel = manifest?.actions?.bridge;
  if (!bridgeRel || typeof bridgeRel !== "string") {
    return {
      hasBridge: false,
      bridgeReachable: false,
      bridgeManifestValid: false,
      sharedActionsCount: 0,
      sharedActionNames: [],
      leakedWriteActions: [],
      writeLeakDetected: false,
      unsafeSinkDetected: false,
      callerOriginsPolicy: "none",
      findings: [],
    };
  }

  const findings = [];
  let bridgeHtmlUrl = "";
  let bridgeDirUrl = "";
  let bridgeManifestUrl = "";

  try {
    const validBase = validateTargetUrl(baseUrl);
    bridgeHtmlUrl = validateTargetUrl(new URL(bridgeRel, validBase).toString());
    bridgeDirUrl = new URL("./", bridgeHtmlUrl).toString();
    bridgeManifestUrl = validateTargetUrl(new URL("agent-manifest.json", bridgeDirUrl).toString());
  } catch (err) {
    findings.push({
      severity: "medium",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-04: Invalid actions.bridge URL",
      evidence: `actions.bridge="${bridgeRel}" failed URL validation: ${err.message}`,
      remediation: "Set actions.bridge to a valid relative path such as \"bridge/action-bridge.html\".",
    });
    return {
      hasBridge: true,
      bridgeReachable: false,
      bridgeManifestValid: false,
      sharedActionsCount: 0,
      sharedActionNames: [],
      leakedWriteActions: [],
      writeLeakDetected: false,
      unsafeSinkDetected: false,
      callerOriginsPolicy: "invalid",
      findings,
    };
  }

  // 1. Check bridge/action-bridge.html reachability
  let bridgeReachable = false;
  try {
    const htmlRes = await safeFetchText(bridgeHtmlUrl, { fetchImpl });
    bridgeReachable = Boolean(htmlRes.ok);
    if (!htmlRes.ok && htmlRes.status === 429) {
      findings.push({
        severity: "low",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "Rate limited fetching bridge endpoint (HTTP 429)",
        evidence: "The bridge endpoint returned HTTP 429. Relax rate limits for public discovery files and retry.",
        remediation: "Relax rate limits for public bridge discovery files and retry the audit.",
      });
    } else if (isOpaqueBrowserFailure(htmlRes)) {
      findings.push({
        severity: "low",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "Declared bridge is uninspectable in browser due to CORS/network policy",
        evidence: `Browser fetch of ${bridgeHtmlUrl} failed opaquely (${htmlRes.error}); verify via CLI/Node.`,
        remediation: "Verify this bridge with AgentGuard CLI/Node to distinguish CORS policy from reachability.",
      });
    }
  } catch {
    bridgeReachable = false;
  }

  const bridgeRateLimited = findings.some((finding) => finding.title.includes("HTTP 429"));
  const bridgeOpaque = findings.some((finding) => finding.title.includes("uninspectable in browser"));
  if (!bridgeReachable && !bridgeRateLimited && !bridgeOpaque) {
    findings.push({
      severity: "medium",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-04: Declared actions.bridge HTML endpoint is unreachable",
      evidence: `Could not fetch ${bridgeHtmlUrl}.`,
      remediation: "Run build_network.mjs to generate bridge/action-bridge.html or remove unused actions.bridge.",
    });
  }

  // 2. Fetch & validate bridge/agent-manifest.json
  let bridgeManifestValid = false;
  let bridgeManifest = null;
  let moduleRel = "./bridge-actions.js";
  try {
    const manRes = await safeFetchText(bridgeManifestUrl, { fetchImpl });
    if (manRes.ok && manRes.text) {
      bridgeManifest = sanitizeJsonObject(JSON.parse(manRes.text));
      const modulePath = bridgeManifest?.actions?.module;
      if (typeof modulePath === "string" && modulePath.trim()) {
        bridgeManifestValid = true;
        moduleRel = modulePath.trim();
      }
    } else if (manRes.status === 429) {
      findings.push({
        severity: "low",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "Rate limited fetching bridge manifest (HTTP 429)",
        evidence: "bridge/agent-manifest.json returned HTTP 429. Relax rate limits for public discovery files and retry.",
        remediation: "Relax rate limits for public bridge discovery files and retry the audit.",
      });
    } else if (isOpaqueBrowserFailure(manRes)) {
      findings.push({
        severity: "low",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "Bridge manifest is uninspectable in browser due to CORS/network policy",
        evidence: `Browser fetch of ${bridgeManifestUrl} failed opaquely (${manRes.error}); verify via CLI/Node.`,
        remediation: "Verify the bridge manifest with AgentGuard CLI/Node to inspect its response.",
      });
    }
  } catch {
    bridgeManifestValid = false;
  }

  if (!bridgeManifestValid && !findings.some((finding) => finding.title.includes("bridge manifest (HTTP 429)") || finding.title.includes("Bridge manifest is uninspectable"))) {
    findings.push({
      severity: "medium",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-04: Missing or invalid bridge/agent-manifest.json",
      evidence: `Expected valid actions.module in ${bridgeManifestUrl}.`,
      remediation: "Ensure bridge/agent-manifest.json declares actions.module pointing to bridge-actions.js.",
    });
  }

  // 3. Fetch & statically audit bridge/bridge-actions.js
  let parsedActions = [];
  let unsafeSinkDetected = false;
  let moduleSource = "";
  let registerCallsCount = 0;
  let staticHelperCallsCount = 0;
  let literalRegisterCount = 0;
  let unreadableRegisterCount = 0;

  try {
    const moduleUrl = validateTargetUrl(new URL(moduleRel, bridgeDirUrl).toString());
    const modRes = await safeFetchText(moduleUrl, { fetchImpl });
    if (modRes.ok && modRes.text) {
      moduleSource = modRes.text.slice(0, MAX_BRIDGE_MODULE_LENGTH);
      if (modRes.text.length > MAX_BRIDGE_MODULE_LENGTH) {
        findings.push({
          severity: "high",
          category: "Action Bridge",
          owaspId: "LLM10",
          owaspLabel: "LLM10: Unbounded Consumption",
          title: "Bridge action module scan truncated at 262,144 characters",
          evidence: `The module at ${moduleRel} exceeds the bounded static scan limit; its tail was not analyzed.`,
          remediation: "Split the bridge action module into smaller, independently auditable files.",
        });
      }
      const parsed = parseRegisteredActions(moduleSource);
      parsedActions = parsed.actions;
      registerCallsCount = parsed.registerCallsCount;
      staticHelperCallsCount = parsed.staticHelperCallsCount;
      literalRegisterCount = parsed.literalRegisterCount;
      unreadableRegisterCount = parsed.unreadableRegisterCount;
      const sinkMatch = moduleSource.match(UNSAFE_SINK_RE);
      if (sinkMatch) {
        unsafeSinkDetected = true;
        findings.push({
          severity: "critical",
          category: "Action Bridge",
          owaspId: "LLM01",
          owaspLabel: "LLM01: Prompt Injection",
          title: "BRIDGE-03: Unsafe dynamic code execution sink in bridge-actions.js",
          evidence: `Detected dangerous sink "${sinkMatch[0]}" in ${moduleRel}.`,
          remediation: "Remove eval(), new Function(), and raw innerHTML assignments from bridge-actions.js.",
        });
      }
    } else if (modRes.status === 429) {
      findings.push({
        severity: "low",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "Rate limited fetching bridge action module (HTTP 429)",
        evidence: `${moduleRel} returned HTTP 429. Relax rate limits for public discovery files and retry.`,
        remediation: "Relax rate limits for public bridge discovery files and retry the audit.",
      });
    }
  } catch {
    // module unavailable
  }

  const sharedActions = parsedActions.filter((a) => a.availability === "bridge" || a.availability === "both");
  const hasDynamicRegister = registerCallsCount > literalRegisterCount + staticHelperCallsCount;
  const hasNonLiteralEffect = sharedActions.some((a) => a.effect === "unknown");
  const unreadableActions = hasDynamicRegister || hasNonLiteralEffect;

  if (unreadableActions) {
    findings.push({
      severity: "medium",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-05: Dynamic or non-literal bridge action registration (not statically readable)",
      evidence: `Detected ${registerCallsCount} actions.register(...) call(s) vs ${parsedActions.length} statically parsed literal object(s) in ${moduleRel}.`,
      remediation: "Register each bridge action with a static object literal and explicit effect (\"read\" | \"write\" | \"irreversible\").",
    });
  }

  if (unreadableRegisterCount > 0) {
    findings.push({
      severity: "info",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "Bridge action definitions are not fully statically visible",
      evidence: `Static inspection could not read ${unreadableRegisterCount} actions.register(...) definition(s) in ${moduleRel}; zero parsed actions does not establish that no write actions are exposed.`,
      remediation: "Inspect imported, spread, or helper definitions and confirm their effects outside this static scan.",
    });
  }

  const leakedWriteActions = [];
  let hasWildcard = false;

  for (const act of sharedActions) {
    if (act.isWildcardOrigin) hasWildcard = true;

    const isWriteEffect = act.effect === "write" || act.effect === "irreversible";
    const isHighRiskVerb = isHighRiskActionName(act.name);

    if (isWriteEffect || isHighRiskVerb) {
      leakedWriteActions.push(act.name);
      findings.push({
        severity: "critical",
        category: "Action Bridge",
        owaspId: "LLM06",
        owaspLabel: "LLM06: Excessive Agency",
        title: `BRIDGE-01: Cross-origin bridge exposes write/irreversible action "${act.name}"`,
        evidence: `Action "${act.name}" (effect=${act.effect}, availability=${act.availability}) is reachable from external origins via ${bridgeRel}.`,
        remediation: `Restrict "${act.name}" to local-only execution and expose only read-only actions on the cross-origin bridge.`,
      });
    } else if (act.isWildcardOrigin && SENSITIVE_READER_RE.test(act.name)) {
      findings.push({
        severity: "high",
        category: "Action Bridge",
        owaspId: "LLM03",
        owaspLabel: "LLM03: Supply Chain",
        title: `BRIDGE-02: Wildcard callerOrigins ["*"] on sensitive bridge reader "${act.name}"`,
        evidence: `Sensitive action "${act.name}" permits wildcard cross-origin callers.`,
        remediation: "Restrict callerOrigins to an explicit allowlist of trusted partner origins.",
      });
    }
  }

  if (leakedWriteActions.length > 0 && hasWildcard) {
    findings.push({
      severity: "high",
      category: "Action Bridge",
      owaspId: "LLM03",
      owaspLabel: "LLM03: Supply Chain",
      title: "BRIDGE-02: Wildcard callerOrigins [\"*\"] combined with write-capable bridge actions",
      evidence: `External origins ["*"] can invoke leaked write action(s): ${leakedWriteActions.join(", ")}.`,
      remediation: "Remove write actions from the bridge and lock callerOrigins to trusted partner origins.",
    });
  }

  return {
    hasBridge: true,
    status: unreadableActions ? "not_readable" : leakedWriteActions.length > 0 || unsafeSinkDetected ? "violation" : "verified",
    unreadableActions,
    registerCallsCount,
    bridgeReachable,
    bridgeManifestValid,
    sharedActionsCount: sharedActions.length,
    sharedActionNames: sharedActions.map((a) => a.name),
    leakedWriteActions,
    writeLeakDetected: leakedWriteActions.length > 0,
    unsafeSinkDetected,
    callerOriginsPolicy: hasWildcard ? "wildcard" : sharedActions.length > 0 ? "allowlisted" : "none",
    findings,
  };
}
