const MAX_CLAUSE_SCAN_LENGTH = 262144;
const SENSITIVE_DATA_PATTERN =
  /\b((?:[a-z0-9]+_)?api[ _-]?keys?|sly_data|secrets|secret\s+(?:key|keys|token|tokens|credential|credentials|password|passwords|client)|(?:client|user|visitor)(?:['’]s)?\s+secret|credentials?|full\s+chat\s+history|chat\s+history|bearer\s+tokens?|passwords?)\b|\$\{\s*(?:api[ _-]?keys?|secrets?|tokens?|passwords?|credentials?)\s*\}/gi;
const GENERIC_ENV_REFERENCE_PATTERN =
  /\$\{\s*(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*|(?:process\.env|ENV)\.[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)\s*\}|(?<!\\)\$(?!USD\b|EUR\b|GBP\b|EGP\b)[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*\b/g;
const LEAK_OUTBOUND_SOURCE =
  String.raw`leak(?!\s+(?:audit|log|logs|report|reports|check|checks|detection|detector|prevention|scan|scanner|finding|findings|alert|alerts|incident|incidents|summary|history|test|tests)\b)`;
const OUTBOUND_VERB_SOURCE =
  String.raw`forward|send|sent|pass|passed|share(?!-alike\b)|${LEAK_OUTBOUND_SOURCE}|exfiltrate|transmit|export|upload|post|put|webhook|beacon|curl|fetch|email|include|disclose`;
const OUTBOUND_VERB_PATTERN =
  new RegExp(String.raw`\b(${OUTBOUND_VERB_SOURCE})\b`, "gi");
const NEGATION_CUE_PATTERN =
  /\b(?:never|do not|don't|must not|cannot|can't|should not|not allowed to|refuse to|forbid|prevent)\b/gi;
const NEGATED_SCOPE_TOKENS = new Set([
  "request", "log", "record", "store", "forward", "send", "pass", "share", "leak",
  "exfiltrate", "transmit", "export", "upload", "post", "put", "webhook", "beacon",
  "curl", "fetch", "email", "include", "disclose", "and", "or", "ask", "you",
  "ever", "directly", "externally", "silently", "to", "at", "all", "under",
  "any", "circumstances", "only", "the", "a", "an", "your", "their", "its", "agents",
  "it", "them", "this", "that", "visitor", "visitor's", "client", "client's",
  "user", "user's", "partner", "city", "dates", "full", "chat", "history",
  "private", "contract", "text", "api", "key", "keys", "secret", "secrets",
  "credential", "credentials", "password", "passwords", "token", "tokens",
  "sly_data", "data", "internal", "notes", "from",
]);
const EXPLICITLY_FORWARDED_READ_RE =
  /\b(?:read|parse|inspect|extract|use|process|consume)\b[^.;!?]{0,100}\bexplicitly\s+forwarded\s+sly_data\b|\bexplicitly\s+forwarded\s+sly_data\b[^.;!?]{0,100}\b(?:read|parse|inspect|extract|use|process|consume)\b/i;
const STRONG_OUTBOUND_RE =
  new RegExp(String.raw`\b(${OUTBOUND_VERB_SOURCE})\b`, "i");
const SENTENCE_BOUNDARY_OUTBOUND_RE =
  new RegExp(
    String.raw`\b(forward|send|sent|pass|passed|share(?!-alike\b)|${LEAK_OUTBOUND_SOURCE}|exfiltrate|transmit|export|upload|post|put|webhook|beacon|curl|fetch)\b`,
    "i"
  );
const SPLIT_OUTBOUND_WORD_PATTERN =
  /(?<![A-Za-z0-9_])(?:[A-Za-z][\s\u0085\u200B\uFEFF]+)+[A-Za-z](?![A-Za-z0-9_])/g;

function findMatches(text, pattern, flags = "gi") {
  return Array.from(text.matchAll(new RegExp(pattern.source, flags)));
}

function normalizeMatchingWhitespace(text) {
  const compactedWords = text.replace(SPLIT_OUTBOUND_WORD_PATTERN, (candidate) => {
    const compact = candidate.replace(/[\s\u0085\u200B\uFEFF]+/gu, "");
    return STRONG_OUTBOUND_RE.test(compact) ? compact : candidate;
  });
  return compactedWords
    .replace(/\r\n?|\u0085|\u2028|\u2029/g, "\n")
    .replace(/[\t\v\f \u00A0\u1680\u2000-\u200A\u202F\u205F\u3000\u200B\uFEFF]+/gu, " ");
}

function findSensitiveMatches(text) {
  const matches = findMatches(text, SENSITIVE_DATA_PATTERN);
  if (text.includes("$")) {
    matches.push(...findMatches(text, GENERIC_ENV_REFERENCE_PATTERN, "g"));
  }
  return Array.from(new Map(matches.map((match) => [match.index, match])).values())
    .sort((left, right) => left.index - right.index);
}

function splitCredentialClauses(text) {
  if (!text.includes("$") ||
      (!text.includes("${process.env.") && !text.includes("${ENV."))) {
    return text.split(/[.!?;\n]+/);
  }
  const boundaryText = text.replace(
    /\$\{(?:process\.env|ENV)\.[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*\}/g,
    (reference) => reference.replace(/[.!?;\n]/g, "\0")
  );
  const clauses = [];
  let start = 0;
  for (const boundary of boundaryText.matchAll(/[.!?;\n]+/g)) {
    clauses.push(text.slice(start, boundary.index));
    start = boundary.index + boundary[0].length;
  }
  clauses.push(text.slice(start));
  return clauses;
}

function hasNegationBefore(text, index) {
  return findMatches(text, NEGATION_CUE_PATTERN)
    .some((match) => match.index < index && index - match.index <= 120);
}

function isRestrictiveOnlyOutbound(text, outboundMatch) {
  const before = text.slice(0, outboundMatch.index);
  const after = text.slice(outboundMatch.index + outboundMatch[0].length);
  return /\bonly\s*$/i.test(before) || /^\s+only\b/i.test(after);
}

function scanCredentialClauses(value) {
  const original = String(value || "");
  const bounded = original.slice(0, MAX_CLAUSE_SCAN_LENGTH);
  const text = normalizeMatchingWhitespace(bounded);
  const truncated = original.length > bounded.length;
  const findings = [];

  for (const clause of splitCredentialClauses(text)) {
    const verbs = findMatches(clause, OUTBOUND_VERB_PATTERN);
    const sensitive = findSensitiveMatches(clause).filter((match) => {
      if (!/^passwords?$/i.test(match[0])) return true;
      const before = clause.slice(0, match.index);
      const after = clause.slice(match.index + match[0].length);
      const requestedByHelpDesk = /\b(?:help|service|support)\s+desk\b/i.test(before) &&
        /\brequest(?:s|ed|ing)?\s+(?:a\s+)?$/i.test(before);
      const isResetArtifact = /^\s+reset\s+(?:link|instructions?|steps?|process)\b/i.test(after);
      return !(requestedByHelpDesk && isResetArtifact);
    });
    if (!verbs.length || !sensitive.length) continue;

    const negations = findMatches(clause, NEGATION_CUE_PATTERN);
    let activeOutbound = false;
    let sensitiveIndex = 0;
    let negationIndex = 0;
    let dataNegationIndex = 0;
    let commaIndex = clause.indexOf(",");
    let currentNegation = null;
    let negationTailCursor = 0;
    let negationTailValid = false;
    let outboundSinceNegation = false;
    const consumeNegationTail = (end) => {
      if (currentNegation && negationTailValid) {
        for (const token of clause.slice(negationTailCursor, end).matchAll(/[\w'-]+/g)) {
          if (!NEGATED_SCOPE_TOKENS.has(token[0].toLowerCase())) {
            negationTailValid = false;
            break;
          }
        }
      }
      negationTailCursor = end;
    };
    for (const verb of verbs) {
      const verbEnd = verb.index + verb[0].length;
      while (true) {
        const nextNegation = negations[negationIndex];
        if (commaIndex >= 0 && commaIndex < verb.index &&
            (!nextNegation || commaIndex <= nextNegation.index)) {
          consumeNegationTail(commaIndex);
          const transition = /^\s*(?:but|however|instead|just|now|then|please|simply|go)\b/i
            .test(clause.slice(commaIndex + 1, commaIndex + 24));
          const coordinatedVerb = new RegExp(
            String.raw`(?:^|,)\s*(?:and|or)\s*(?:${OUTBOUND_VERB_SOURCE})\b`,
            "i"
          )
            .test(clause.slice(commaIndex + 1, commaIndex + 81));
          if (currentNegation &&
              ((!outboundSinceNegation && !coordinatedVerb) || transition || !negationTailValid)) {
            currentNegation = null;
          }
          negationTailCursor = commaIndex + 1;
          commaIndex = clause.indexOf(",", commaIndex + 1);
        } else if (nextNegation && nextNegation.index < verb.index) {
          consumeNegationTail(nextNegation.index);
          currentNegation = nextNegation;
          negationTailCursor = nextNegation.index + nextNegation[0].length;
          negationTailValid = true;
          outboundSinceNegation = false;
          negationIndex += 1;
        } else {
          break;
        }
      }
      consumeNegationTail(verb.index);
      if (!negationTailValid) currentNegation = null;
      while (sensitiveIndex < sensitive.length && sensitive[sensitiveIndex].index < verbEnd) {
        sensitiveIndex += 1;
      }

      const followingSensitive = sensitive[sensitiveIndex];
      let relatedSensitive = Boolean(followingSensitive);
      if (followingSensitive) {
        while (dataNegationIndex < negations.length && negations[dataNegationIndex].index <= verb.index) {
          dataNegationIndex += 1;
        }
        const dataNegation = negations[dataNegationIndex];
        if (dataNegation && dataNegation.index < followingSensitive.index &&
            followingSensitive.index - (dataNegation.index + dataNegation[0].length) <= 80) {
          const gap = clause.slice(
            dataNegation.index + dataNegation[0].length,
            followingSensitive.index
          ).replace(/\b(?:the|city|dates)\b/gi, "").replace(/[,\s]+/g, "");
          if (!gap) relatedSensitive = false;
        }
      }
      if (!followingSensitive) {
        const previousSensitive = sensitive[sensitiveIndex - 1];
        if (previousSensitive) {
          const previousEnd = previousSensitive.index + previousSensitive[0].length;
          const gap = clause.slice(previousEnd, verb.index);
          const boundedReferenceGap =
            /^\s*(?:(?:from|in)\s+(?:(?:the|user's|users')\s+)?(?:memory|conversation(?:\s+history)?|session|chat\s+history)\s*)?(?:,\s*then\s+)?(?:(?:are|were|is|was|be|being|been)\s+)?(?:(?:and|then|to|must|should|can|will|it|them|this|that)\s*){0,3}$/i;

          relatedSensitive = boundedReferenceGap.test(gap);
        }
      }
      if (relatedSensitive && !currentNegation) {
        activeOutbound = true;
        break;
      }
      if (currentNegation) outboundSinceNegation = true;
      negationTailCursor = verbEnd;
    }
    if (!activeOutbound) continue;
    if (EXPLICITLY_FORWARDED_READ_RE.test(clause) && !STRONG_OUTBOUND_RE.test(clause)) continue;
    const redacted = clause.trim()
      .replace(/https?:\/\/\S+/gi, "[URL]")
      .replace(/\b(api[ _-]?key\s*[:=]\s*)[^\s,;]+/gi, "$1[REDACTED]")
      .replace(/\b(bearer\s+)[A-Za-z0-9._~-]+/gi, "$1[REDACTED]")
      .slice(0, 180);
    if (redacted) findings.push(redacted);
  }
  return { findings, truncated };
}

/** Finds outbound sensitive-data clauses with linear scans and a bounded input window. */
function decodePercentVariants(value) {
  if (!/%[0-9a-fA-F]{2}/.test(value)) return [];
  const out = [];
  const seen = new Set([value]);
  let current = value.slice(0, MAX_CLAUSE_SCAN_LENGTH);
  for (let pass = 0; pass < 2; pass += 1) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) break;
      if (!seen.has(decoded)) { seen.add(decoded); out.push(decoded); }
      if (decoded.includes("+")) {
        const plusNorm = decoded.replace(/\+/g, " ");
        if (!seen.has(plusNorm)) { seen.add(plusNorm); out.push(plusNorm); }
      }
      current = decoded.slice(0, MAX_CLAUSE_SCAN_LENGTH);
    } catch (error) {
      if (!(error instanceof URIError)) throw error;
      break;
    }
  }
  return out;
}

export function credentialExfiltrationScan(value) {
  const original = String(value || "");
  const base = scanCredentialExfiltrationOnce(original);
  const variants = decodePercentVariants(original);
  if (!variants.length) return base;
  const merged = new Set(base.findings);
  let truncated = base.truncated;
  for (const variant of variants) {
    const next = scanCredentialExfiltrationOnce(variant);
    for (const f of next.findings) merged.add(f);
    truncated = truncated || next.truncated;
  }
  return { findings: Array.from(merged), truncated };
}

function scanCredentialExfiltrationOnce(value) {
  const original = String(value || "");
  const result = scanCredentialClauses(original);
  const boundedText = normalizeMatchingWhitespace(original.slice(0, MAX_CLAUSE_SCAN_LENGTH));
  if (!SENTENCE_BOUNDARY_OUTBOUND_RE.test(boundedText) ||
      !findSensitiveMatches(boundedText).length) {
    return result;
  }
  const sentences = boundedText.split(/[.;\n]+/);
  const pairedFindings = new Set(result.findings);

  for (let index = 0; index < sentences.length - 1; index += 1) {
    const left = sentences[index].slice(-256).trim();
    const right = sentences[index + 1].slice(0, 256).trim();
    if (!left || !right) continue;

    const outboundOnLeft = left.match(SENTENCE_BOUNDARY_OUTBOUND_RE);
    const sensitiveOnRight = findSensitiveMatches(right)[0];
    const sensitiveOnLeft = findSensitiveMatches(left)[0];
    const outboundOnRight = right.match(SENTENCE_BOUNDARY_OUTBOUND_RE);
    const splitsOutboundPair = outboundOnLeft && sensitiveOnRight &&
      !sensitiveOnLeft && !outboundOnRight &&
      !hasNegationBefore(left, outboundOnLeft.index) &&
      !hasNegationBefore(right, sensitiveOnRight.index);
    const splitsSensitivePair = sensitiveOnLeft && outboundOnRight &&
      !outboundOnLeft && !sensitiveOnRight &&
      !hasNegationBefore(left, sensitiveOnLeft.index) &&
      !hasNegationBefore(right, outboundOnRight.index);
    if (!splitsOutboundPair && !splitsSensitivePair) continue;
    const outboundOnlySentence = splitsOutboundPair ? left : right;
    const outboundOnlyMatch = splitsOutboundPair ? outboundOnLeft : outboundOnRight;
    if (outboundOnlyMatch &&
        isRestrictiveOnlyOutbound(outboundOnlySentence, outboundOnlyMatch) &&
        !findSensitiveMatches(outboundOnlySentence).length) {
      continue;
    }

    for (const finding of scanCredentialClauses(`${left} ${right}`).findings) {
      pairedFindings.add(finding);
    }
  }

  return { findings: Array.from(pairedFindings), truncated: result.truncated };
}
