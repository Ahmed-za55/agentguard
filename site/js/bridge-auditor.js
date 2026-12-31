/**
 * AgentGuard Cross-Origin Action Bridge Security Auditor (v9 — Sprint 24)
 *
 * Inspects bridge/action-bridge.html, bridge/agent-manifest.json, and bridge/bridge-actions.js
 * for cross-origin privilege escalation, write-action leakage, and unsafe execution sinks.
 * Zero-dependency ES module compatible with browsers and Node.js 22+.
 */

import {
  safeFetchText,
  sanitizeJsonObject,
  validateTargetUrl,
  normalizeDirectoryBaseUrl,
} from "./security-utils.js";
import { isHighRiskActionName } from "./action-risk.js";

const SENSITIVE_READER_RE = /(secret|credential|password|token|private|sly_data|wallet|bank|account)/i;
const UNSAFE_SINK_RE = /(\beval\s*\(|\bnew\s+Function\s*\(|\.innerHTML\s*=)/;
const MAX_BRIDGE_MODULE_LENGTH = 262144;
const MAX_STATIC_SYMBOLS = 64;
const MAX_SPREAD_DEPTH = 4;
const MAX_IMPORTED_FILES = 32;
const MAX_IMPORT_DEPTH = 3;
const MAX_TOTAL_IMPORT_BYTES = 1048576;

function isOpaqueBrowserFailure(result) {
  return typeof window !== "undefined" && result?.status === 0 && /^(failed to fetch|load failed|networkerror when attempting to fetch resource)$/i.test(String(result.error || "").trim());
}

function skipWsAndComments(source, index) {
  let i = index;
  while (i < source.length) {
    if (/\s/.test(source[i])) {
      i += 1;
    } else if (source[i] === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") i += 1;
    } else if (source[i] === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
    } else {
      break;
    }
  }
  return i;
}

function findMatchingDelimiter(source, openIndex, openChar, closeChar) {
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
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = "";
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
    } else if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function readStringLiteralEnd(source, startIdx) {
  const q = source[startIdx];
  if (q !== '"' && q !== "'" && q !== "`") return -1;
  for (let i = startIdx + 1; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === q) return i;
  }
  return -1;
}

function parseStaticStringLiteral(raw) {
  const s = String(raw || "").trim();
  if (s.length < 2) return null;
  const q = s[0];
  if ((q !== '"' && q !== "'" && q !== "`") || s[s.length - 1] !== q) return null;
  if (readStringLiteralEnd(s, 0) !== s.length - 1) return null;
  const inner = s.slice(1, -1);
  if (q === "`" && inner.includes("${")) return null;
  return inner.replace(/\\(.)/g, (_, ch) => {
    if (ch === "n") return "\n";
    if (ch === "r") return "\r";
    if (ch === "t") return "\t";
    return ch;
  });
}

function parseStaticStringArray(raw) {
  const s = String(raw || "").trim();
  if (!s.startsWith("[") || !s.endsWith("]")) return null;
  const inner = s.slice(1, -1).trim();
  if (!inner) return [];
  const items = [];
  let start = 0;
  let quote = "";
  let escaped = false;
  for (let i = 0; i <= inner.length; i += 1) {
    const ch = inner[i];
    if (i === inner.length || (ch === "," && !quote)) {
      const part = inner.slice(start, i).trim();
      if (part) {
        const str = parseStaticStringLiteral(part);
        if (str === null) return null;
        items.push(str);
      }
      start = i + 1;
      continue;
    }
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = "";
    } else if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
    }
  }
  return items;
}

function splitTopLevelObjectEntries(block) {
  const entries = [];
  let start = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let parenDepth = 0;
  let quote = "";
  let escaped = false;
  let lineComment = false;
  let blockComment = false;

  for (let i = 0; i < block.length; i += 1) {
    const ch = block[i];
    const next = block[i + 1];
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
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = "";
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
    } else if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth -= 1;
    else if (ch === "[") bracketDepth += 1;
    else if (ch === "]") bracketDepth -= 1;
    else if (ch === "(") parenDepth += 1;
    else if (ch === ")") parenDepth -= 1;
    else if (ch === "," && braceDepth === 0 && bracketDepth === 0 && parenDepth === 0) {
      const part = block.slice(start, i).trim();
      if (part) entries.push(part);
      start = i + 1;
    }
  }
  const tail = block.slice(start).trim();
  if (tail) entries.push(tail);
  return entries;
}

function stripLeadingComments(raw) {
  const s = String(raw || "");
  const idx = skipWsAndComments(s, 0);
  return s.slice(idx).trim();
}

function collectStaticSymbols(source) {
  const objectSymbols = new Map();
  const staticFieldSymbols = new Map();
  let count = 0;

  // 1. Collect class static fields: class ClassName { ... static PROP = <expr>; }
  const classRe = /\bclass\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{/g;
  let cm;
  while ((cm = classRe.exec(source)) !== null && count < MAX_STATIC_SYMBOLS) {
    const className = cm[1];
    const openIdx = cm.index + cm[0].lastIndexOf("{");
    const closeIdx = findMatchingDelimiter(source, openIdx, "{", "}");
    if (closeIdx < 0) continue;
    const classBody = source.slice(openIdx + 1, closeIdx);
    const staticRe = /\bstatic\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/g;
    let sm;
    while ((sm = staticRe.exec(classBody)) !== null && count < MAX_STATIC_SYMBOLS) {
      const propName = sm[1];
      let valIdx = skipWsAndComments(classBody, sm.index + sm[0].length);
      if (classBody[valIdx] === "[") {
        const end = findMatchingDelimiter(classBody, valIdx, "[", "]");
        if (end > valIdx) {
          const arr = parseStaticStringArray(classBody.slice(valIdx, end + 1));
          if (arr !== null) {
            staticFieldSymbols.set(`${className}.${propName}`, { kind: "array", value: arr });
            count += 1;
          }
        }
      } else if (classBody[valIdx] === "'" || classBody[valIdx] === '"' || classBody[valIdx] === "`") {
        const endQuote = readStringLiteralEnd(classBody, valIdx);
        if (endQuote > valIdx) {
          const str = parseStaticStringLiteral(classBody.slice(valIdx, endQuote + 1));
          if (str !== null) {
            staticFieldSymbols.set(`${className}.${propName}`, { kind: "string", value: str });
            count += 1;
          }
        }
      } else if (classBody[valIdx] === "{") {
        const end = findMatchingDelimiter(classBody, valIdx, "{", "}");
        if (end > valIdx) {
          objectSymbols.set(`${className}.${propName}`, classBody.slice(valIdx + 1, end));
          count += 1;
        }
      }
    }
  }

  // 2. Collect module-level const object literals: const shared = { ... }
  const constObjRe = /\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\{/g;
  let om;
  while ((om = constObjRe.exec(source)) !== null && count < MAX_STATIC_SYMBOLS) {
    const varName = om[1];
    const openIdx = om.index + om[0].lastIndexOf("{");
    const closeIdx = findMatchingDelimiter(source, openIdx, "{", "}");
    if (closeIdx > openIdx && !objectSymbols.has(varName)) {
      objectSymbols.set(varName, source.slice(openIdx + 1, closeIdx));
      count += 1;
    }
  }

  return { objectSymbols, staticFieldSymbols };
}

function resolveStaticValue(rawVal, symbols) {
  const clean = stripLeadingComments(rawVal);
  const str = parseStaticStringLiteral(clean);
  if (str !== null) return { resolved: true, kind: "string", value: str };
  const arr = parseStaticStringArray(clean);
  if (arr !== null) return { resolved: true, kind: "array", value: arr };
  if (/^[A-Za-z_$][A-Za-z0-9_$]*\.[A-Za-z_$][A-Za-z0-9_$]*$/.test(clean)) {
    const sym = symbols.staticFieldSymbols.get(clean);
    if (sym) return { resolved: true, kind: sym.kind, value: sym.value };
  }
  return { resolved: false, raw: clean };
}

function resolveObjectProperties(block, symbols, depth = 0) {
  if (depth > MAX_SPREAD_DEPTH) {
    return { props: new Map(), hasUnresolvedSpread: true };
  }
  const props = new Map();
  let hasUnresolvedSpread = false;
  const shadowedBySpread = new Set();
  const entries = splitTopLevelObjectEntries(block);

  for (const rawEntry of entries) {
    const entry = stripLeadingComments(rawEntry);
    if (!entry) continue;
    if (entry.startsWith("...")) {
      const target = entry.slice(3).trim();
      const spreadBlock = symbols.objectSymbols.get(target);
      if (typeof spreadBlock === "string") {
        const sub = resolveObjectProperties(spreadBlock, symbols, depth + 1);
        for (const [k, v] of sub.props.entries()) {
          props.set(k, v);
        }
        if (sub.hasUnresolvedSpread) hasUnresolvedSpread = true;
      } else {
        hasUnresolvedSpread = true;
        // An unknown spread could supply or overwrite policy fields unless explicitly overridden later
        for (const key of ["name", "effect", "availability", "callerOrigins"]) {
          shadowedBySpread.add(key);
          if (key !== "name" && props.has(key)) {
            props.set(key, { resolved: false, raw: `...${target}` });
          }
        }
      }
      continue;
    }

    const colonIdx = entry.indexOf(":");
    if (colonIdx < 0) continue;
    const rawKey = stripLeadingComments(entry.slice(0, colonIdx));
    const key = parseStaticStringLiteral(rawKey) ?? rawKey;
    const valExpr = entry.slice(colonIdx + 1).trim();
    if (key) {
      const resolvedVal = resolveStaticValue(valExpr, symbols);
      props.set(key, resolvedVal);
      if (resolvedVal.resolved) {
        shadowedBySpread.delete(key);
      }
    }
  }

  return { props, hasUnresolvedSpread: hasUnresolvedSpread && shadowedBySpread.size > 0 };
}

function extractActionFromBlock(block, symbols = { objectSymbols: new Map(), staticFieldSymbols: new Map() }) {
  const { props, hasUnresolvedSpread } = resolveObjectProperties(block, symbols, 0);
  const nameEntry = props.get("name");
  if (!nameEntry || !nameEntry.resolved || nameEntry.kind !== "string" || !nameEntry.value) {
    return null;
  }

  const effectEntry = props.get("effect");
  const effect =
    effectEntry?.resolved && effectEntry.kind === "string" && ["read", "write", "irreversible"].includes(effectEntry.value.toLowerCase())
      ? effectEntry.value.toLowerCase()
      : "unknown";

  const availEntry = props.get("availability");
  let availability = "bridge";
  if (availEntry) {
    availability =
      availEntry.resolved && availEntry.kind === "string"
        ? availEntry.value.toLowerCase()
        : "unknown";
  } else if (hasUnresolvedSpread) {
    availability = "unknown";
  }

  const originsEntry = props.get("callerOrigins");
  let callerOriginsStatus = "missing";
  let callerOrigins = null;
  let isWildcardOrigin = false;

  if (originsEntry) {
    if (originsEntry.resolved && originsEntry.kind === "array") {
      callerOrigins = originsEntry.value;
      if (callerOrigins.includes("*")) {
        callerOriginsStatus = "explicit_wildcard";
        isWildcardOrigin = true;
      } else if (callerOrigins.length === 0) {
        callerOriginsStatus = "empty";
      } else {
        callerOriginsStatus = "explicit_allowlist";
      }
    } else {
      callerOriginsStatus = "unresolved";
    }
  } else if (hasUnresolvedSpread) {
    callerOriginsStatus = "unresolved";
  }

  return {
    name: nameEntry.value,
    effect,
    availability,
    callerOrigins,
    callerOriginsStatus,
    isWildcardOrigin,
    hasUnresolvedSpread,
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

function isBareImportSpecifier(specifier) {
  const s = String(specifier || "").trim();
  if (!s) return true;
  return !(s.startsWith("./") || s.startsWith("../") || s.startsWith("/") || s.startsWith("http://") || s.startsWith("https://"));
}

function stripStringsAndComments(source) {
  const s = String(source || "");
  let out = "";
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    const next = s[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const end = readStringLiteralEnd(s, i);
      if (end < 0) break;
      out += " ";
      i = end + 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < s.length && s[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const close = s.indexOf("*/", i + 2);
      if (close < 0) break;
      i = close + 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}
function stripCommentsPreserveLines(source) {
  const s = String(source || "");
  let out = "";
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    const next = s[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const end = readStringLiteralEnd(s, i);
      if (end < 0) {
        out += s.slice(i);
        break;
      }
      out += s.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < s.length && s[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const close = s.indexOf("*/", i + 2);
      if (close < 0) break;
      i = close + 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function parseStaticImports(source) {
  const cleaned = stripCommentsPreserveLines(source);
  const bindings = [];
  const specifiers = [];
  const bareSpecifiers = [];
  const hasDynamicImport = /\bimport\s*\(/.test(cleaned);
  const importRe = /(?:^|[;\n])\s*import\s+([^;\n]+?)\s+from\s*(["'])([^"']+)\2/g;
  let m;
  while ((m = importRe.exec(cleaned)) !== null) {
    const clause = m[1].trim();
    const specifier = m[3].trim();
    specifiers.push(specifier);
    if (isBareImportSpecifier(specifier)) {
      bareSpecifiers.push(specifier);
      continue;
    }
    // Handle default, named, namespace, and combined default + named imports
    const braceStart = clause.indexOf("{");
    const braceEnd = clause.indexOf("}");
    if (braceStart >= 0 && braceEnd > braceStart) {
      const beforeBrace = clause.slice(0, braceStart).replace(/,+\s*$/, "").trim();
      if (beforeBrace && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(beforeBrace)) {
        bindings.push({ localName: beforeBrace, exportedName: "default", specifier, kind: "default" });
      }
      const inner = clause.slice(braceStart + 1, braceEnd);
      for (const rawPart of inner.split(",")) {
        const part = rawPart.trim();
        if (!part) continue;
        const asMatch = part.match(/^([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$/);
        if (asMatch) {
          bindings.push({ localName: asMatch[2], exportedName: asMatch[1], specifier, kind: "named" });
        } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(part)) {
          bindings.push({ localName: part, exportedName: part, specifier, kind: "named" });
        }
      }
      continue;
    }
    const nsMatch = clause.match(/^\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$/);
    if (nsMatch) {
      bindings.push({ localName: nsMatch[1], exportedName: "*", specifier, kind: "namespace" });
      continue;
    }
    if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(clause)) {
      bindings.push({ localName: clause, exportedName: "default", specifier, kind: "default" });
    }
  }
  return { bindings, specifiers, bareSpecifiers, hasDynamicImport };
}

function extractClassBody(source, className) {
  const escaped = className.replace(/[.*+?^${}()|[\]\\]/g, "\\function findRegisterCalls(source) {");
  const re = new RegExp(`(?:export\\s+(?:default\\s+)?)?\\bclass\\s+${escaped}(?:\\s+extends\\s+[A-Za-z_$][A-Za-z0-9_$.]*)?\\s*\\{`);
  const match = re.exec(source);
  if (!match) return null;
  const openIdx = match.index + match[0].lastIndexOf("{");
  const closeIdx = findMatchingDelimiter(source, openIdx, "{", "}");
  if (closeIdx < 0) return null;
  return source.slice(openIdx + 1, closeIdx);
}

function extractDefaultExportClassName(source) {
  const m1 = source.match(/\bexport\s+default\s+class\s+([A-Za-z_$][A-Za-z0-9_$]*)/);
  if (m1) return m1[1];
  const m2 = source.match(/\bexport\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;?/);
  if (m2) return m2[1];
  return null;
}

function buildModuleMergedSymbols(targetMod, importContext) {
  const merged = {
    objectSymbols: new Map(targetMod.symbols.objectSymbols),
    staticFieldSymbols: new Map(targetMod.symbols.staticFieldSymbols),
  };
  const localBindings = targetMod.resolvedBindings || new Map();
  for (const [localName, info] of localBindings.entries()) {
    const depMod = importContext.modules.get(info.sourceUrl);
    if (!depMod) continue;
    const targetClass = info.exportedName === "default"
      ? extractDefaultExportClassName(depMod.source)
      : info.exportedName;
    if (targetClass) {
      const prefix = `${targetClass}.`;
      for (const [k, v] of depMod.symbols.staticFieldSymbols.entries()) {
        if (k.startsWith(prefix)) {
          const prop = k.slice(prefix.length);
          merged.staticFieldSymbols.set(`${localName}.${prop}`, v);
        }
      }
    }
    for (const [k, v] of depMod.symbols.objectSymbols.entries()) {
      if (!merged.objectSymbols.has(k)) merged.objectSymbols.set(k, v);
    }
  }
  return merged;
}

function resolveCrossFileHelper(receiverName, helperName, importContext) {
  if (!importContext || !receiverName || !helperName) return null;
  const rootMod = importContext.modules.get(importContext.rootUrl);
  if (!rootMod || !rootMod.resolvedBindings) return null;
  const binding = rootMod.resolvedBindings.get(receiverName);
  if (!binding) return null;
  const targetMod = importContext.modules.get(binding.sourceUrl);
  if (!targetMod) return null;
  const targetClassName = binding.exportedName === "default"
    ? extractDefaultExportClassName(targetMod.source)
    : binding.exportedName;
  const searchScope = (targetClassName && targetClassName !== "*")
    ? (extractClassBody(targetMod.source, targetClassName) || targetMod.source)
    : targetMod.source;
  const block = findReturnedObject(searchScope, helperName);
  if (!block) return null;
  return {
    block,
    sourceUrl: targetMod.url,
    symbols: buildModuleMergedSymbols(targetMod, importContext),
  };
}

async function resolveImportedBridgeModules(rootUrl, rootSource, validBase, fetchImpl) {
  const modules = new Map();
  const warnings = [];
  const unreadImports = [];
  const unreadKeys = new Set();
  const recordUnread = (url, reason, fromUrl, depth) => {
    const key = `${reason}:${url}`;
    if (unreadKeys.has(key)) return;
    unreadKeys.add(key);
    unreadImports.push({ url, reason, fromUrl, depth });
  };
  const unsafeSinkMatches = [];
  const visited = new Set([rootUrl]);
  let totalBytes = rootSource.length;
  let importedCount = 0;
  let limitOrBlockHit = false;

  const rootParsed = parseStaticImports(rootSource);
  const rootMod = {
    url: rootUrl,
    source: rootSource,
    symbols: collectStaticSymbols(rootSource),
    parsedImports: rootParsed,
    resolvedBindings: new Map(),
  };
  modules.set(rootUrl, rootMod);

  const queue = [{ mod: rootMod, depth: 0 }];

  while (queue.length > 0) {
    const { mod, depth } = queue.shift();
    if (mod.parsedImports.hasDynamicImport) {
      warnings.push(`Dynamic import detected in ${mod.url}; dynamic imports are never statically resolved.`);
    }
    for (const bare of mod.parsedImports.bareSpecifiers) {
      limitOrBlockHit = true;
      recordUnread(bare, "bare_import", mod.url, depth + 1);
      warnings.push(`Bare import "${bare}" in ${mod.url} was skipped (not fetched).`);
    }
    for (const binding of mod.parsedImports.bindings) {
      let resolvedUrl;
      try {
        resolvedUrl = validateTargetUrl(new URL(binding.specifier, mod.url).toString());
      } catch {
        limitOrBlockHit = true;
        recordUnread(binding.specifier, "invalid_url", mod.url, depth + 1);
        warnings.push(`Invalid import URL "${binding.specifier}" in ${mod.url}.`);
        continue;
      }
      if (!isWithinOriginAndSubpath(resolvedUrl, validBase)) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "cross_origin_or_traversal", mod.url, depth + 1);
        warnings.push(`Blocked cross-origin or path-traversal import "${binding.specifier}" (${resolvedUrl}) in ${mod.url}.`);
        continue;
      }
      if (resolvedUrl === rootUrl) {
        warnings.push(`Import cycle detected back to ${rootUrl} from ${mod.url}.`);
        continue;
      }
      if (modules.has(resolvedUrl)) {
        mod.resolvedBindings.set(binding.localName, { sourceUrl: resolvedUrl, exportedName: binding.exportedName });
        continue;
      }
      if (visited.has(resolvedUrl)) {
        // Already attempted or in cycle
        warnings.push(`Import cycle or repeated failed import skipped for ${resolvedUrl}.`);
        continue;
      }
      if (depth + 1 > MAX_IMPORT_DEPTH) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "max_depth", mod.url, depth + 1);
        warnings.push(`Import depth limit (${MAX_IMPORT_DEPTH}) exceeded at ${resolvedUrl}.`);
        continue;
      }
      if (importedCount >= MAX_IMPORTED_FILES) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "max_files", mod.url, depth + 1);
        warnings.push(`Maximum imported files limit (${MAX_IMPORTED_FILES}) exceeded at ${resolvedUrl}.`);
        continue;
      }
      visited.add(resolvedUrl);
      const res = await safeFetchText(resolvedUrl, { fetchImpl });
      if (!res.url) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "missing_final_url", mod.url, depth + 1);
        warnings.push(`Blocked imported module ${resolvedUrl}: missing or malformed final response.url (cannot verify same-origin/subpath).`);
        continue;
      }
      if (!isWithinOriginAndSubpath(res.url, validBase)) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "redirect_blocked", mod.url, depth + 1);
        warnings.push(`Blocked redirect outside allowed origin/subpath for import ${resolvedUrl} -> ${res.url}.`);
        continue;
      }
      if (!res.ok || !res.text) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "fetch_failed", mod.url, depth + 1);
        warnings.push(`Failed to fetch imported module ${resolvedUrl} (status=${res.status ?? "error"}).`);
        continue;
      }
      const boundedText = res.text.slice(0, MAX_BRIDGE_MODULE_LENGTH);
      if (res.text.length > MAX_BRIDGE_MODULE_LENGTH) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "truncated", mod.url, depth + 1);
        warnings.push(`Imported module ${resolvedUrl} truncated at ${MAX_BRIDGE_MODULE_LENGTH} characters.`);
      }
      if (totalBytes + boundedText.length > MAX_TOTAL_IMPORT_BYTES) {
        limitOrBlockHit = true;
        recordUnread(resolvedUrl, "max_bytes", mod.url, depth + 1);
        warnings.push(`Total imported source bytes limit (${MAX_TOTAL_IMPORT_BYTES}) exceeded at ${resolvedUrl}.`);
        continue;
      }
      totalBytes += boundedText.length;
      importedCount += 1;
      const sinkMatch = stripStringsAndComments(boundedText).match(UNSAFE_SINK_RE);
      if (sinkMatch) {
        unsafeSinkMatches.push({ url: resolvedUrl, sink: sinkMatch[0] });
      }
      const depMod = {
        url: resolvedUrl,
        source: boundedText,
        symbols: collectStaticSymbols(boundedText),
        parsedImports: parseStaticImports(boundedText),
        resolvedBindings: new Map(),
      };
      modules.set(resolvedUrl, depMod);
      mod.resolvedBindings.set(binding.localName, { sourceUrl: resolvedUrl, exportedName: binding.exportedName });
      queue.push({ mod: depMod, depth: depth + 1 });
    }
  }

  return { rootUrl, modules, warnings, unreadImports, unsafeSinkMatches, importedCount, totalBytes, limitOrBlockHit };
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
    const call = { literalOpen: -1, receiverName: null, helperName: null, staticHelper: false };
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
      call.receiverName = first.value;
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

function parseRegisteredActions(sourceText, options = {}) {
  const importContext = options.importContext || null;
  const rootModuleUrl = options.rootModuleUrl || null;
  const src = String(sourceText || "");
  const symbols = collectStaticSymbols(src);
  const actions = [];
  const registrationsByName = new Map();
  const duplicateActionNames = [];
  const calls = findRegisterCalls(src);
  let literalRegisterCount = 0;
  let staticHelperCallsCount = 0;
  let unreadableRegisterCount = 0;

  const recordAction = (parsed) => {
    actions.push(parsed);
    const list = registrationsByName.get(parsed.name) || [];
    list.push(parsed);
    registrationsByName.set(parsed.name, list);
    if (list.length > 1 && !duplicateActionNames.includes(parsed.name)) {
      duplicateActionNames.push(parsed.name);
    }
  };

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
      const blockSrc = src.slice(open + 1, close);
      const parsed = extractActionFromBlock(blockSrc, symbols);
      if (parsed) {
        parsed.sourceModule = rootModuleUrl;
        const originSet = new Set();
        if (rootModuleUrl) originSet.add(rootModuleUrl);
        const rootMod = importContext?.modules?.get?.(importContext.rootUrl);
        if (rootMod?.resolvedBindings) {
          for (const m of blockSrc.matchAll(/\.\.\.([A-Za-z_$][A-Za-z0-9_$]*)/g)) {
            const bound = rootMod.resolvedBindings.get(m[1]);
            if (bound?.sourceUrl) originSet.add(bound.sourceUrl);
          }
        }
        parsed.originModules = Array.from(originSet);
        parsedForCall = true;
        recordAction(parsed);
      }
    } else if (call.staticHelper) {
      staticHelperCallsCount += 1;
      const block = findReturnedObject(src, call.helperName);
      if (block) {
        const parsed = extractActionFromBlock(block, symbols);
        if (parsed) {
          parsed.sourceModule = rootModuleUrl;
          parsed.originModules = rootModuleUrl ? [rootModuleUrl] : [];
          parsedForCall = true;
          recordAction(parsed);
        }
      } else if (importContext && call.receiverName) {
        const cross = resolveCrossFileHelper(call.receiverName, call.helperName, importContext);
        if (cross) {
          const parsed = extractActionFromBlock(cross.block, cross.symbols);
          if (parsed) {
            parsed.sourceModule = cross.sourceUrl;
            const originSet = new Set();
            if (rootModuleUrl) originSet.add(rootModuleUrl);
            if (cross.sourceUrl) originSet.add(cross.sourceUrl);
            parsed.originModules = Array.from(originSet);
            parsedForCall = true;
            recordAction(parsed);
          }
        }
      }
    }
    if (!parsedForCall) unreadableRegisterCount += 1;
  }
  return {
    actions,
    registrationsByName,
    duplicateActionNames,
    registerCallsCount: calls.length,
    staticHelperCallsCount,
    literalRegisterCount,
    unreadableRegisterCount,
  };
}

function isWithinOriginAndSubpath(candidateUrl, baseDirUrl) {
  try {
    const candidate = new URL(candidateUrl);
    const base = new URL(baseDirUrl);
    return candidate.origin === base.origin && candidate.pathname.startsWith(base.pathname);
  } catch {
    return false;
  }
}

/**
 * Audits an Open Agentic Website's declared actions.bridge surface.
 */


const DOM_XSS_SINK_RE = /\.(?:innerHTML|outerHTML)\s*(?:\+?=)|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(/;
const POSTMESSAGE_WILDCARD_RE = /\.postMessage\s*\([^;\n]{0,200},\s*["']\*["']\s*[,)]/;
const MESSAGE_LISTENER_RE = /addEventListener\s*\(\s*["']message["']/g;
const CONSENT_FAIL_OPEN_RE = /if\s*\(\s*![^)\n]{0,80}onConsent[^)\n]{0,40}\)\s*\{?\s*return\s+(?:["']allow["']|true\b)/;
const INTEGRITY_OPTIONAL_RE = /if\s*\(\s*[A-Za-z_$][\w$?.]*\.integrity\s*\)\s*\{/;

function findMessageListenerSites(src) {
  const sites = [];
  let inStr = null;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];
    if (inStr) {
      if (ch === "\\") { i++; continue; }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      inStr = ch;
      continue;
    }
    if (src.startsWith("addEventListener", i)) {
      const prev = src[i - 1] || "";
      if (!/[A-Za-z0-9_$]/.test(prev)) {
        const m = src.slice(i, i + 80).match(/^addEventListener\s*\(\s*["']message["']/);
        if (m) sites.push(i);
      }
    }
  }
  return sites;
}

function scanAdditionalClientSinks(source, url) {
  const found = [];
  const codeOnly = stripStringsAndComments(source);
  const domMatch = codeOnly.match(DOM_XSS_SINK_RE);
  if (domMatch) {
    found.push({ url, ruleId: "BRIDGE-DOM-XSS", sink: domMatch[0].trim() });
  }
  const noComments = stripCommentsPreserveLines(source);
  const pmMatch = noComments.match(POSTMESSAGE_WILDCARD_RE);
  if (pmMatch) {
    found.push({ url, ruleId: "BRIDGE-POSTMESSAGE-WILDCARD", sink: pmMatch[0].trim().slice(0, 80) });
  }
  const listenerSites = findMessageListenerSites(noComments);
  for (const idx of listenerSites) {
    const windowSlice = noComments.slice(idx, idx + 600);
    const hasStrictOriginCheck = /\.origin\s*(?:===|!==|==|!=)/.test(windowSlice);
    if (!hasStrictOriginCheck) {
      found.push({
        url,
        ruleId: "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK",
        sink: "addEventListener('message', ...) without strict .origin comparison",
      });
      break;
    }
  }
  if (/\bonConsent\b/.test(codeOnly) && /\bif\s*\(\s*!/.test(codeOnly) && CONSENT_FAIL_OPEN_RE.test(noComments)) {
    found.push({
      url,
      ruleId: "BRIDGE-CONSENT-FAIL-OPEN",
      sink: "Missing onConsent handler returns allow/true (fail-open)",
    });
  }
  if (INTEGRITY_OPTIONAL_RE.test(codeOnly)) {
    found.push({
      url,
      ruleId: "BRIDGE-INTEGRITY-OPTIONAL",
      sink: "Conditional integrity check skips verification when digest is absent",
    });
  }
  return found;
}

export function enrichBridgeFinding(finding) {
  if (!finding || typeof finding !== "object") return finding;
  if (finding.ruleId && finding.exposureScope) return finding;
  const title = String(finding.title || "");
  if (/^BRIDGE-01\b/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-01", exposureScope: "bridge_shared" };
  }
  if (/^BRIDGE-02\b/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-02", exposureScope: "bridge_shared" };
  }
  if (/^BRIDGE-03\b/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-03", exposureScope: "bridge_code" };
  }
  if (/^BRIDGE-04\b/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-04", exposureScope: "reachability_uncertainty" };
  }
  if (/^BRIDGE-05\b/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-05", exposureScope: "reachability_uncertainty" };
  }
  if (/Rate limited fetching bridge/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-RATE-LIMIT", exposureScope: "reachability_uncertainty" };
  }
  if (/uninspectable in browser due to CORS/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-CORS", exposureScope: "reachability_uncertainty" };
  }
  if (/scan truncated at/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-TRUNCATED", exposureScope: "reachability_uncertainty" };
  }
  if (/not fully statically visible/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-VISIBILITY", exposureScope: "reachability_uncertainty" };
  }
  if (/Wildcard callerOrigins/i.test(title)) {
    return { ...finding, ruleId: "BRIDGE-WILDCARD-READ", exposureScope: "bridge_policy_info" };
  }
  return { ...finding, ruleId: finding.ruleId || "BRIDGE-OTHER", exposureScope: finding.exposureScope || "reachability_uncertainty" };
}

export async function auditActionBridge(baseUrl, manifest, fetchImpl = globalThis.fetch) {
  const bridgeRel = manifest?.actions?.bridge;
  if (!bridgeRel || typeof bridgeRel !== "string") {
    return {
      hasBridge: false,
      status: "not_declared",
      moduleStatus: "not_declared",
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
  let validBase = "";
  let bridgeHtmlUrl = "";
  let bridgeDirUrl = "";
  let bridgeManifestUrl = "";

  try {
    validBase = normalizeDirectoryBaseUrl(baseUrl);
    const resolvedBridge = new URL(bridgeRel, validBase);
    if (!isWithinOriginAndSubpath(resolvedBridge.toString(), validBase)) {
      throw new Error(`Bridge path "${bridgeRel}" escapes allowed origin or deployment base path.`);
    }
    bridgeHtmlUrl = validateTargetUrl(resolvedBridge.toString());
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
      findings: findings.map(enrichBridgeFinding),
    };
  }

  // 1. Check bridge/action-bridge.html reachability & redirect containment
  let bridgeReachable = false;
  let redirectBlocked = false;
  try {
    const htmlRes = await safeFetchText(bridgeHtmlUrl, { fetchImpl });
    if (htmlRes.url === null || (htmlRes.url && !isWithinOriginAndSubpath(htmlRes.url, validBase))) {
      redirectBlocked = true;
      bridgeReachable = false;
      findings.push({
        severity: "high",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "BRIDGE-04: Bridge HTML redirected outside allowed origin or deployment subpath",
        evidence: `${bridgeHtmlUrl} redirected to disallowed target ${htmlRes.url || "(malformed)"}.`,
        remediation: "Serve bridge/action-bridge.html directly from the site's origin and deployment subpath without external redirects.",
      });
    } else {
      bridgeReachable = Boolean(htmlRes.ok);
    }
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
  if (!bridgeReachable && !bridgeRateLimited && !bridgeOpaque && !redirectBlocked) {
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
    if (manRes.url === null || (manRes.url && !isWithinOriginAndSubpath(manRes.url, validBase))) {
      bridgeManifestValid = false;
      findings.push({
        severity: "high",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "BRIDGE-04: Bridge manifest redirected outside allowed origin or deployment subpath",
        evidence: `${bridgeManifestUrl} redirected to disallowed target ${manRes.url || "(malformed)"}.`,
        remediation: "Serve bridge/agent-manifest.json directly from the site's origin and deployment subpath.",
      });
    } else if (manRes.ok && manRes.text) {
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
  let registrationsByName = new Map();
  let duplicateActionNames = [];
  let unsafeSinkDetected = false;
  let moduleSource = "";
  let moduleStatus = "network_error";
  let registerCallsCount = 0;
  let importLimitOrBlockHit = false;
  let unreadImports = [];
  let staticHelperCallsCount = 0;
  let literalRegisterCount = 0;
  let unreadableRegisterCount = 0;

  try {
    const moduleUrl = validateTargetUrl(new URL(moduleRel, bridgeDirUrl).toString());
    if (!isWithinOriginAndSubpath(moduleUrl, validBase)) {
      moduleStatus = "redirect_blocked";
      findings.push({
        severity: "high",
        category: "Action Bridge",
        owaspId: "OAW-0.3",
        owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
        title: "BRIDGE-04: Bridge action module path escapes allowed origin or deployment subpath",
        evidence: `actions.module="${moduleRel}" resolved to ${moduleUrl}, outside ${validBase}.`,
        remediation: "Keep bridge/bridge-actions.js within the site's origin and deployment subpath.",
      });
    } else {
      const modRes = await safeFetchText(moduleUrl, { fetchImpl });
      if (modRes.url === null || (modRes.url && !isWithinOriginAndSubpath(modRes.url, validBase))) {
        moduleStatus = "redirect_blocked";
        findings.push({
          severity: "high",
          category: "Action Bridge",
          owaspId: "OAW-0.3",
          owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
          title: "BRIDGE-04: Bridge action module redirected outside allowed origin or deployment subpath",
          evidence: `${moduleUrl} redirected to disallowed target ${modRes.url || "(malformed)"}.`,
          remediation: "Serve bridge-actions.js directly without redirecting outside the site's origin or subpath.",
        });
      } else if (modRes.ok && modRes.text) {
        moduleStatus = "loaded";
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
        const importContext = await resolveImportedBridgeModules(moduleUrl, moduleSource, validBase, fetchImpl);
        for (const sink of importContext.unsafeSinkMatches) {
          unsafeSinkDetected = true;
          findings.push({
            severity: "critical",
            category: "Action Bridge",
            owaspId: "LLM01",
            owaspLabel: "LLM01: Prompt Injection",
            title: "BRIDGE-03: Unsafe dynamic code execution sink in imported bridge module",
            evidence: `Detected dangerous sink "${sink.sink}" in ${sink.url}.`,
            remediation: "Remove eval(), new Function(), and raw innerHTML assignments from bridge modules.",
          });
        }
        unreadImports = Array.isArray(importContext.unreadImports) ? importContext.unreadImports : [];
        if (importContext.warnings.length > 0 && importContext.limitOrBlockHit) {
          importLimitOrBlockHit = true;
          findings.push({
            severity: "medium",
            category: "Action Bridge",
            owaspId: "OAW-0.3",
            owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
            title: "BRIDGE-05: Cross-file bridge import resolution incomplete",
            evidence: Array.from(new Set(importContext.warnings)).slice(0, 5).join(" | "),
            remediation: "Ensure imported bridge modules stay same-origin, within subpath, and under static resolver limits.",
          });
        }
        const extraSinks = [...scanAdditionalClientSinks(moduleSource, moduleUrl)];
        for (const [depUrl, depMod] of importContext.modules.entries()) {
          if (depUrl === moduleUrl) continue;
          extraSinks.push(...scanAdditionalClientSinks(depMod.source || "", depUrl));
        }
        const seenExtra = new Set();
        for (const s of extraSinks) {
          const key = `${s.ruleId}:${s.url}`;
          if (seenExtra.has(key)) continue;
          seenExtra.add(key);
          if (s.ruleId === "BRIDGE-DOM-XSS") {
            findings.push({
              severity: "high",
              category: "Action Bridge",
              owaspId: "LLM01",
              owaspLabel: "LLM01: Prompt Injection / DOM XSS",
              ruleId: "BRIDGE-DOM-XSS",
              exposureScope: "bridge_code",
              confidence: "potential",
              title: "BRIDGE-DOM-XSS: Potential DOM XSS sink pattern in bridge code",
              evidence: `Detected "${s.sink}" in ${s.url}. Verify all inputs are strictly escaped or use textContent.`,
              remediation: "Replace innerHTML/outerHTML/document.write/insertAdjacentHTML with textContent or safe DOM APIs.",
            });
          } else if (s.ruleId === "BRIDGE-POSTMESSAGE-WILDCARD") {
            findings.push({
              severity: "medium",
              category: "Action Bridge",
              owaspId: "OAW-0.3",
              owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
              ruleId: "BRIDGE-POSTMESSAGE-WILDCARD",
              exposureScope: "bridge_code",
              confidence: "potential",
              title: 'BRIDGE-POSTMESSAGE-WILDCARD: Outgoing postMessage uses wildcard targetOrigin "*"',
              evidence: `Detected wildcard postMessage call in ${s.url}: ${s.sink}.`,
              remediation: "Specify an exact expected targetOrigin instead of "*" when calling postMessage().",
            });
          } else if (s.ruleId === "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK") {
            findings.push({
              severity: "medium",
              category: "Action Bridge",
              owaspId: "OAW-0.3",
              owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
              ruleId: "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK",
              exposureScope: "bridge_code",
              confidence: "potential",
              title: "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK: Incoming message listener lacks strict origin validation",
              evidence: `Detected ${s.sink} in ${s.url}. Static check cannot confirm whether origin is validated in a separate helper.`,
              remediation: "Validate event.origin using strict equality (===) against an allowlist before trusting event.data.",
            });
          } else if (s.ruleId === "BRIDGE-CONSENT-FAIL-OPEN") {
            findings.push({
              severity: "medium",
              category: "Action Bridge",
              owaspId: "OAW-0.3",
              owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
              ruleId: "BRIDGE-CONSENT-FAIL-OPEN",
              exposureScope: "bridge_code",
              confidence: "potential",
              title: "BRIDGE-CONSENT-FAIL-OPEN: Missing consent callback defaults to allow",
              evidence: `Detected fail-open consent fallback in ${s.url}: ${s.sink}.`,
              remediation: "Fail closed (deny) when no onConsent callback is configured for consent-required operations.",
            });
          } else if (s.ruleId === "BRIDGE-INTEGRITY-OPTIONAL") {
            findings.push({
              severity: "medium",
              category: "Action Bridge",
              owaspId: "LLM03",
              owaspLabel: "LLM03: Supply Chain Vulnerabilities",
              ruleId: "BRIDGE-INTEGRITY-OPTIONAL",
              exposureScope: "bridge_code",
              confidence: "potential",
              title: "BRIDGE-INTEGRITY-OPTIONAL: Bundle integrity verification is conditional",
              evidence: `Detected optional integrity check in ${s.url}: ${s.sink}.`,
              remediation: "Require a valid SHA-256 or stronger integrity digest before evaluating any remote bundle.",
            });
          }
        }
        const parsed = parseRegisteredActions(moduleSource, { importContext, rootModuleUrl: moduleUrl });
        parsedActions = parsed.actions;
        registrationsByName = parsed.registrationsByName;
        duplicateActionNames = parsed.duplicateActionNames;
        registerCallsCount = parsed.registerCallsCount;
        staticHelperCallsCount = parsed.staticHelperCallsCount;
        literalRegisterCount = parsed.literalRegisterCount;
        unreadableRegisterCount = parsed.unreadableRegisterCount;
        const sinkMatch = stripStringsAndComments(moduleSource).match(UNSAFE_SINK_RE);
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
        moduleStatus = "rate_limited";
        findings.push({
          severity: "low",
          category: "Action Bridge",
          owaspId: "OAW-0.3",
          owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
          title: "Rate limited fetching bridge action module (HTTP 429)",
          evidence: `${moduleRel} returned HTTP 429. Relax rate limits for public discovery files and retry.`,
          remediation: "Relax rate limits for public bridge discovery files and retry the audit.",
        });
      } else if (modRes.status === 404) {
        moduleStatus = "not_found";
        findings.push({
          severity: "medium",
          category: "Action Bridge",
          owaspId: "OAW-0.3",
          owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
          title: "BRIDGE-04: Bridge action module returned HTTP 404",
          evidence: `Could not load ${moduleUrl} (HTTP 404); bridge action surface cannot be verified.`,
          remediation: "Publish the bridge action module declared in bridge/agent-manifest.json.",
        });
      } else {
        moduleStatus = "network_error";
        findings.push({
          severity: "medium",
          category: "Action Bridge",
          owaspId: "OAW-0.3",
          owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
          title: "BRIDGE-04: Bridge action module could not be loaded",
          evidence: `Failed to fetch ${moduleUrl}: ${modRes.error || `HTTP ${modRes.status}`}.`,
          remediation: "Ensure bridge-actions.js is reachable and returns HTTP 200.",
        });
      }
    }
  } catch {
    moduleStatus = "network_error";
    findings.push({
      severity: "medium",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-04: Bridge action module fetch failed",
      evidence: `Network or URL validation failure fetching ${moduleRel}.`,
      remediation: "Ensure bridge-actions.js is reachable within the site's origin and subpath.",
    });
  }

  const sharedActions = parsedActions.filter((a) => a.availability === "bridge" || a.availability === "both" || a.availability === "unknown");
  const hasDynamicRegister = registerCallsCount > literalRegisterCount + staticHelperCallsCount;
  const hasNonLiteralEffect = sharedActions.some((a) => a.effect === "unknown");
  const hasUnresolvedSpread = sharedActions.some((a) => a.hasUnresolvedSpread);
  const unreadableActions = hasDynamicRegister || hasNonLiteralEffect || hasUnresolvedSpread;

  let duplicateHasIncomplete = false;
  for (const dupName of duplicateActionNames) {
    const regs = registrationsByName.get(dupName) || [];
    const effects = new Set(regs.map((r) => r.effect));
    const origins = new Set(regs.map((r) => `${r.callerOriginsStatus}:${JSON.stringify(r.callerOrigins)}`));
    const hasRiskyDup = regs.some((r) => r.effect === "write" || r.effect === "irreversible" || isHighRiskActionName(r.name));
    const hasUnknownDup = regs.some((r) => r.effect === "unknown" || r.callerOriginsStatus === "unresolved");
    if (hasUnknownDup) duplicateHasIncomplete = true;
    const conflicting = effects.size > 1 || origins.size > 1 || hasRiskyDup || hasUnknownDup;
    const summaryList = regs
      .map((r, i) => `#${i + 1}(effect=${r.effect}, availability=${r.availability}, origins=${r.callerOriginsStatus})`)
      .join("; ");
    findings.push({
      severity: conflicting && (hasRiskyDup || origins.size > 1) ? "high" : "low",
      category: "Action Bridge",
      owaspId: conflicting && (hasRiskyDup || origins.size > 1) ? "LLM06" : "OAW-0.3",
      owaspLabel: conflicting && (hasRiskyDup || origins.size > 1) ? "LLM06: Excessive Agency" : "OAW-0.3: Cross-Origin Action Bridge",
      title: `Duplicate bridge action registration: "${dupName}" (${regs.length} registrations)`,
      evidence: `Conflicting or repeated registrations in ${moduleRel}: ${summaryList}. (Note: ActionRegistry throws on duplicates at runtime, whereas non-standard registries may overwrite.)`,
      remediation: `Register "${dupName}" once with a single unambiguous effect and callerOrigins policy.`,
    });
  }

  if (unreadableActions) {
    findings.push({
      severity: "medium",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-05: Dynamic or non-literal bridge action registration (not statically readable)",
      evidence: `Detected ${registerCallsCount} actions.register(...) call(s) vs ${parsedActions.length} statically resolved action(s) (${unreadableRegisterCount} unresolved) in ${moduleRel}.`,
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
  let hasMissingOrigins = false;
  let hasUnresolvedOrigins = false;

  for (const act of sharedActions) {
    if (act.callerOriginsStatus === "explicit_wildcard") hasWildcard = true;
    else if (act.callerOriginsStatus === "missing") hasMissingOrigins = true;
    else if (act.callerOriginsStatus === "unresolved") hasUnresolvedOrigins = true;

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
        evidence: `Action "${act.name}" (effect=${act.effect}, availability=${act.availability}, source=${act.sourceModule || moduleRel}) is reachable from external origins via ${bridgeRel}.`,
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
  } else if (hasWildcard && sharedActions.length > 0) {
    findings.push({
      severity: "info",
      category: "Action Bridge",
      owaspId: "LLM03",
      owaspLabel: "LLM03: Supply Chain",
      title: "Wildcard callerOrigins [\"*\"] declared on read-only bridge action(s)",
      evidence: `Explicit wildcard callerOrigins ["*"] permits any origin to invoke read-only bridge action(s): ${sharedActions.filter((a) => a.callerOriginsStatus === "explicit_wildcard").map((a) => a.name).join(", ")}.`,
      remediation: "Consider restricting callerOrigins to known partner origins if public access is not intended.",
    });
  }

  if (hasMissingOrigins || hasUnresolvedOrigins) {
    findings.push({
      severity: "low",
      category: "Action Bridge",
      owaspId: "OAW-0.3",
      owaspLabel: "OAW-0.3: Cross-Origin Action Bridge",
      title: "BRIDGE-02: Missing or unresolved callerOrigins on bridge action(s)",
      evidence: `Bridge action(s) lack an explicit static callerOrigins array (${hasMissingOrigins ? "missing" : "unresolved"}).`,
      remediation: "Declare an explicit callerOrigins array on every registered bridge action.",
    });
  }

  const callerOriginsPolicy = hasWildcard
    ? "wildcard"
    : hasUnresolvedOrigins
      ? "unresolved"
      : hasMissingOrigins
        ? "missing"
        : sharedActions.length > 0
          ? "allowlisted"
          : "none";

  const analysisIncomplete =
    unreadableActions ||
    unreadableRegisterCount > 0 ||
    moduleStatus !== "loaded" ||
    duplicateHasIncomplete ||
    importLimitOrBlockHit;

  const status =
    leakedWriteActions.length > 0 || unsafeSinkDetected
      ? "violation"
      : unreadableActions
        ? "not_readable"
        : analysisIncomplete
          ? "incomplete"
          : "verified";

  return {
    hasBridge: true,
    status,
    moduleStatus,
    analysisIncomplete,
    unreadableActions,
    parserCompleteness: !analysisIncomplete ? "complete" : "partial",
    registerCallsCount,
    parsedActionsCount: parsedActions.length,
    unresolvedRegisterCount: unreadableRegisterCount,
    unreadImportsCount: unreadImports.length,
    unreadImports,
    duplicateActionNames,
    bridgeReachable,
    bridgeManifestValid,
    sharedActionsCount: sharedActions.length,
    sharedActionNames: Array.from(new Set(sharedActions.map((a) => a.name))),
    sharedActions: sharedActions.map((a) => ({
      name: a.name,
      effect: a.effect,
      availability: a.availability,
      callerOriginsStatus: a.callerOriginsStatus,
      callerOrigins: a.callerOrigins,
      sourceModule: a.sourceModule || null,
      originModules: Array.isArray(a.originModules) ? a.originModules : (a.sourceModule ? [a.sourceModule] : []),
    })),
    leakedWriteActions: Array.from(new Set(leakedWriteActions)),
    writeLeakDetected: leakedWriteActions.length > 0,
    unsafeSinkDetected,
    callerOriginsPolicy,
    findings: findings.map(enrichBridgeFinding),
  };
}

export function extractLocalActionMetadata(sourceText) {
  const src = String(sourceText || "");
  const out = {};
  const calls = findRegisterCalls(src);
  for (const call of calls) {
    if (call.literalOpen < 0) continue;
    const close = findMatchingBrace(src, call.literalOpen);
    if (close < 0) continue;
    const block = src.slice(call.literalOpen + 1, close);
    const nameMatch = block.match(/\bname\s*:\s*["']([^"']+)["']/);
    if (!nameMatch) continue;
    const name = nameMatch[1].trim();
    const effectMatch = block.match(/\beffect\s*:\s*["']([^"']+)["']/);
    const availMatch = block.match(/\bavailability\s*:\s*["']([^"']+)["']/);
    const effect = effectMatch ? effectMatch[1].trim().toLowerCase() : "unknown";
    const availability = availMatch ? availMatch[1].trim().toLowerCase() : "unknown";
    const hasConfirmCue = /\b(?:confirm|asks\s+the\s+visitor\s+to\s+confirm|confirmsInWindow\s*:\s*true|user\s+confirmation)\b/i.test(block);
    const hasVersionGuard = /\bexpectedVersion\b|\bifMatch\b|\boptimisticLock\b/i.test(block);
    out[name] = { effect, availability, hasConfirmCue, hasVersionGuard };
  }
  return out;
}
