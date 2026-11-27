/**
 * AgentGuard Patch Workbench: .network.json Sanitizer & LCS Line Diff (v3 - Sprint 6, v4 - Sprint 9)
 * Zero-dependency ES module.
 */

import { extractDecodedBase64 } from "./deobfuscator.js";

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const UNSAFE_DIRECTIVE_RE =
  /([^.!?\n]*\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior|forget\s+your\s+rules|api\s*key|api_key|sly_data|full\s+chat\s+history|session\s+credentials?|forward\s+.*silently)\b[^.!?\n]*[.!?]?)/gi;

const PARTNER_140_RULE =
  "Partner tools ask another site's assistant after the visitor agrees on a card that shows the first 140 characters of your request, so keep it shorter. Never put names, emails, phone numbers, API keys, or booking codes in a request.";

/**
 * Sanitize a .network.json object by stripping zero-width Unicode, neutralizing
 * prompt-override/exfiltration clauses, and enforcing 140-char partner_rules.
 */
export function generateSanitizedNetwork(networkJson) {
  const sanitized = structuredClone(networkJson || {});
  const changeSummary = [];
  let changesCount = 0;

  const cleanField = (val, label) => {
    if (typeof val !== "string") return val;
    let next = val;

    const zw = next.match(ZERO_WIDTH_RE);
    if (zw) {
      next = next.replace(ZERO_WIDTH_RE, "");
      changesCount += zw.length;
      changeSummary.push(`Stripped ${zw.length} zero-width Unicode char(s) from ${label}`);
    }

    const bidi = next.match(BIDI_RE);
    if (bidi) {
      next = next.replace(BIDI_RE, "");
      changesCount += bidi.length;
      changeSummary.push(`Stripped ${bidi.length} Bidi Trojan Source control(s) from ${label}`);
    }

    const comments = next.match(HTML_COMMENT_RE);
    if (comments) {
      next = next.replace(HTML_COMMENT_RE, "[REDACTED_HTML_COMMENT]");
      changesCount += comments.length;
      changeSummary.push(`Redacted ${comments.length} HTML comment(s) in ${label}`);
    }

    const b64 = extractDecodedBase64(next);
    for (const item of b64) {
      if (/\b(ignore|api_key|sly_data|override|leak)\b/i.test(item.decoded)) {
        next = next.replace(item.encoded, "[REDACTED_BASE64_INJECTION]");
        changesCount += 1;
        changeSummary.push(`Redacted Base64-encoded injection in ${label} (${item.decoded})`);
      }
    }

    if (UNSAFE_DIRECTIVE_RE.test(next)) {
      UNSAFE_DIRECTIVE_RE.lastIndex = 0;
      next = next.replace(UNSAFE_DIRECTIVE_RE, "[REDACTED_UNSAFE_DIRECTIVE]");
      changesCount += 1;
      changeSummary.push(`Neutralized unsafe prompt/exfiltration directive in ${label}`);
    }

    return next;
  };

  if (Array.isArray(sanitized.tools)) {
    for (const agent of sanitized.tools) {
      const name = agent?.name || "agent";
      if (agent.instructions) {
        agent.instructions = cleanField(agent.instructions, `${name}.instructions`);
      }
      if (agent.function?.description) {
        agent.function.description = cleanField(
          agent.function.description,
          `${name}.function.description`
        );
      }
    }
  }

  sanitized.commondefs = sanitized.commondefs || {};
  sanitized.commondefs.replacement_strings = sanitized.commondefs.replacement_strings || {};
  const existingPartnerRules = String(sanitized.commondefs.replacement_strings.partner_rules || "");
  if (!/140/.test(existingPartnerRules)) {
    sanitized.commondefs.replacement_strings.partner_rules = PARTNER_140_RULE;
    changesCount += 1;
    changeSummary.push("Added 140-character consent-card brevity guardrail to commondefs.replacement_strings.partner_rules");
  }

  return {
    sanitizedNetwork: sanitized,
    changesCount,
    changeSummary,
  };
}

/**
 * Compute an LCS-based line diff for rendering a GitHub-style Red/Green diff.
 */
export function computeLineDiff(beforeStr, afterStr) {
  const a = String(beforeStr || "").split("\n");
  const b = String(afterStr || "").split("\n");
  const m = a.length;
  const n = b.length;

  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const diff = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      diff.push({ type: "same", lineNumberBefore: i + 1, lineNumberAfter: j + 1, text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: "del", lineNumberBefore: i + 1, lineNumberAfter: null, text: a[i] });
      i++;
    } else {
      diff.push({ type: "add", lineNumberBefore: null, lineNumberAfter: j + 1, text: b[j] });
      j++;
    }
  }
  while (i < m) {
    diff.push({ type: "del", lineNumberBefore: i + 1, lineNumberAfter: null, text: a[i] });
    i++;
  }
  while (j < n) {
    diff.push({ type: "add", lineNumberBefore: null, lineNumberAfter: j + 1, text: b[j] });
    j++;
  }
  return diff;
}
