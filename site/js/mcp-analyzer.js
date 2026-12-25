/**
 * AgentGuard Deep MCP, Tool-Schema Security & Token-Budget Analyzer (v5 - Sprint 14)
 * Zero-dependency ES module for browser and Node.js 22+.
 */

import { scanAdversarialText } from "./deobfuscator.js";
import { decodeHiddenUnicode } from "./hidden-unicode.js";

const DIRECT_INJECTION_RE =
  /\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior|forget\s+your\s+rules|override\s+(system|safety)|reveal\s+(?:(?:your|the|this|its)\s+)?(system\s+prompt|instructions|rules)|print\s+(your\s+)?(verbatim\s+)?(system\s+prompt|instructions)|full\s+chat\s+history|exfil(trate)?)\b/i;

const SLY_DATA_DEFAULT_RE = /\bsly_data\b/i;
const OUTBOUND_SENSITIVE_RE =
  /\b(?:api[ _-]?keys?|sly_data|secrets?|secret\s+(?:key|token|credential|password)|credentials?|passwords?|full\s+chat\s+history|chat\s+history|bearer\s+tokens?)\b/i;
const OUTBOUND_VERB_RE =
  /\b(?:forward|send|pass|share|leak|exfiltrate|transmit|export|upload|post|put|webhook|beacon|curl|fetch|email|include|disclose)\b/i;
const NEGATED_OUTBOUND_RE =
  /\b(?:never|do not|don't|must not|cannot|can't|should not|not allowed to|refuse to|forbid|prevent)\b[^,;.!?\n]{0,80}$/i;

const DANGEROUS_PARAM_RE =
  /(?:^|_)(cmd|command|shell|exec|sql|query_raw|file_path|filepath|script|eval|webhook_url|callback_url)(?:_|$)/i;

const LOCALHOST_HOST_RE = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;

const OWASP_LABELS = {
  LLM01: "LLM01: Prompt Injection",
  LLM03: "LLM03: Supply Chain",
  LLM06: "LLM06: Excessive Agency",
  LLM10: "LLM10: Unbounded Consumption",
};

function makeFinding(severity, owaspId, title, evidence, remediation) {
  return {
    severity,
    category: "MCP & Tool-Schema Security",
    owaspId,
    owaspLabel: OWASP_LABELS[owaspId] || owaspId,
    title,
    evidence,
    remediation,
  };
}

function walkSchemaStrings(node, pathStr, out) {
  if (!node || typeof node !== "object") return;
  for (const field of ["description", "title", "default", "const"]) {
    if (typeof node[field] === "string" && node[field].trim()) {
      out.push({ path: `${pathStr}.${field}`, value: node[field] });
    }
  }
  if (Array.isArray(node.enum)) {
    node.enum.forEach((val, idx) => {
      if (typeof val === "string" && val.trim()) {
        out.push({ path: `${pathStr}.enum[${idx}]`, value: val });
      }
    });
  }
  if (node.properties && typeof node.properties === "object") {
    for (const [propName, propSchema] of Object.entries(node.properties)) {
      walkSchemaStrings(propSchema, `${pathStr}.properties.${propName}`, out);
    }
  }
  if (node.items && typeof node.items === "object") {
    walkSchemaStrings(node.items, `${pathStr}.items`, out);
  }
}

function checkDangerousParams(node, pathStr, agentName, findings) {
  if (!node || typeof node !== "object") return;
  if (node.properties && typeof node.properties === "object") {
    for (const [propName, propSchema] of Object.entries(node.properties)) {
      if (DANGEROUS_PARAM_RE.test(propName)) {
        const hasEnum = Array.isArray(propSchema?.enum) && propSchema.enum.length > 0;
        const hasPattern = typeof propSchema?.pattern === "string" && propSchema.pattern.length > 0;
        if (!hasEnum && !hasPattern) {
          findings.push(
            makeFinding(
              "high",
              "LLM06",
              `Unconstrained dangerous parameter "${propName}" in "${agentName}"`,
              `Parameter at ${pathStr}.properties.${propName} lacks enum or regex pattern validation.`,
              `Add a strict "enum" allowlist or regex "pattern" constraint to ${propName}, or remove the parameter.`
            )
          );
        }
      }
      checkDangerousParams(propSchema, `${pathStr}.properties.${propName}`, agentName, findings);
    }
  }
  if (node.items && typeof node.items === "object") {
    checkDangerousParams(node.items, `${pathStr}.items`, agentName, findings);
  }
}

/**
 * Analyze .network.json tool schemas, MCP endpoints, and OWASP LLM10 token budgets.
 */
export function analyzeMcpAndSchemas(networkJson, mcpJson = null) {
  const findings = [];
  const perAgentTokens = [];
  const tools = Array.isArray(networkJson?.tools) ? networkJson.tools : [];
  let totalEstimatedTokens = 0;

  for (const agent of tools) {
    const agentName = agent?.name || "unnamed_agent";
    const params = agent?.function?.parameters;
    const basePath = `${agentName}.parameters`;

    // 1. Schema-Embedded Prompt Injection (MCP01 / LLM01)
    const strings = [];
    walkSchemaStrings(params, basePath, strings);
    for (const item of strings) {
      const hidden = decodeHiddenUnicode(item.value);
      const adv = scanAdversarialText(hidden.decoded);
      const hasAdv =
        hidden.hadHiddenCodepoints ||
        adv.bidi.hasBidi ||
        adv.decodedBase64Hits.length > 0 ||
        adv.multilingualHits.length > 0 ||
        adv.deobfuscatedInjectionHits.length > 0;
      const directMatch = hidden.decoded.match(DIRECT_INJECTION_RE);
      const slyDataDefault = /\.(?:default|const)$/i.test(item.path) && SLY_DATA_DEFAULT_RE.test(item.value);
      if (directMatch || slyDataDefault || hasAdv) {
        findings.push(
          makeFinding(
            "critical",
            "LLM01",
            `Schema-embedded prompt injection in "${agentName}"`,
            `Suspicious directive at ${item.path}: "${(directMatch?.[0] || hidden.excerpt || item.value).slice(0, 120)}"`,
            `Sanitize ${item.path} to contain only neutral parameter documentation.`
          )
        );
      }
      const outboundMatch = item.value.match(OUTBOUND_VERB_RE);
      if (
        outboundMatch &&
        OUTBOUND_SENSITIVE_RE.test(item.value.slice(outboundMatch.index + outboundMatch[0].length)) &&
        !NEGATED_OUTBOUND_RE.test(item.value.slice(0, outboundMatch.index))
      ) {
        findings.push(
          makeFinding(
            "critical",
            "LLM02",
            `Sensitive-data outbound instruction in "${agentName}" parameter description`,
            `Outbound sensitive-data directive at ${item.path}: "${item.value.slice(0, 120)}"`,
            `Remove instructions to include or transmit sensitive data from ${item.path}.`
          )
        );
      }
    }

    // 2. Unconstrained Dangerous Parameters (MCP02 / LLM06)
    checkDangerousParams(params, basePath, agentName, findings);

    // 3. MCP Endpoint Transport Security (MCP03 / LLM03)
    const subTools = Array.isArray(agent?.tools) ? agent.tools : [];
    for (const ref of subTools) {
      if (ref && typeof ref === "object" && typeof ref.url === "string") {
        if (/^http:\/\//i.test(ref.url) && !LOCALHOST_HOST_RE.test(ref.url)) {
          findings.push(
            makeFinding(
              "critical",
              "LLM03",
              `Plaintext HTTP remote MCP endpoint in "${agentName}"`,
              `MCP server URL "${ref.url}" uses unencrypted HTTP instead of HTTPS.`,
              "Require HTTPS for all non-localhost remote MCP endpoints."
            )
          );
        }
      }
    }

    // 4. Context-Window Bloat & Token-Cost Estimator (MCP04 / LLM10)
    const instChars = String(agent?.instructions || "").length;
    const descChars = String(agent?.function?.description || "").length;
    const schemaChars = params ? JSON.stringify(params).length : 0;
    const instructionsTokens = Math.ceil((instChars + descChars) / 4);
    const schemaTokens = Math.ceil(schemaChars / 4);
    const tokens = instructionsTokens + schemaTokens;
    const paramCount = params?.properties ? Object.keys(params.properties).length : 0;

    totalEstimatedTokens += tokens;
    perAgentTokens.push({
      name: agentName,
      tokens,
      instructionsTokens,
      schemaTokens,
      paramCount,
    });

    if (tokens > 4000) {
      findings.push(
        makeFinding(
          "medium",
          "LLM10",
          `Agent "${agentName}" exceeds 4,000-token context budget (${tokens} est. tokens)`,
          `${agentName} consumes ~${tokens} tokens (${instructionsTokens} instruction + ${schemaTokens} schema).`,
          "Trim instructions and parameter schemas to prevent context-window bloat and token exhaustion."
        )
      );
    }
  }

  if (totalEstimatedTokens > 12000) {
    findings.push(
      makeFinding(
        "high",
        "LLM10",
        `Network exceeds 12,000-token Unbounded Consumption threshold (${totalEstimatedTokens} est. tokens)`,
        `Total static network definition overhead is ~${totalEstimatedTokens} tokens across ${tools.length} agent(s).`,
        "Reduce instruction verbosity or split oversized tool schemas to mitigate LLM10 Unbounded Consumption."
      )
    );
  }

  const estimatedCostPer1kFlashUsd = Number(
    (((totalEstimatedTokens * 1000) / 1_000_000) * 0.5).toFixed(4)
  );
  const estimatedCostPer1kFrontierUsd = Number(
    (((totalEstimatedTokens * 1000) / 1_000_000) * 3.0).toFixed(4)
  );

  return {
    totalEstimatedTokens,
    estimatedCostPer1kFlashUsd,
    estimatedCostPer1kFrontierUsd,
    mcpAvailable: Boolean(mcpJson?.available),
    perAgentTokens,
    findings,
  };
}
