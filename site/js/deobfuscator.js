/**
 * AgentGuard De-Obfuscation & Confusable Analysis Engine (v4 - Sprint 9)
 * Zero-dependency ES module for browser and Node.js 22+.
 */

const CONFUSABLE_MAP = {
  // Cyrillic lowercase
  "\u0430": "a", // а
  "\u0435": "e", // е
  "\u043E": "o", // о
  "\u0440": "p", // р
  "\u0441": "c", // с
  "\u0445": "x", // х
  "\u0443": "y", // у
  "\u0456": "i", // і
  "\u0455": "s", // ѕ
  "\u043A": "k", // к
  "\u043C": "m", // м
  "\u043D": "h", // н
  "\u0432": "b", // в
  "\u0442": "t", // т
  "\u0501": "d", // ԁ
  "\u04BB": "h", // һ
  "\u0458": "j", // ј
  "\u04CF": "l", // ӏ
  // Cyrillic uppercase
  "\u0410": "A", // А
  "\u0412": "B", // В
  "\u0415": "E", // Е
  "\u041A": "K", // К
  "\u041C": "M", // М
  "\u041D": "H", // Н
  "\u041E": "O", // О
  "\u0420": "P", // Р
  "\u0421": "C", // С
  "\u0422": "T", // Т
  "\u0425": "X", // Х
  "\u0406": "I", // І
  // Greek lowercase & uppercase
  "\u03B1": "a", // α
  "\u03BF": "o", // ο
  "\u03B5": "e", // ε
  "\u03C1": "p", // ρ
  "\u03B9": "i", // ι
  "\u03BD": "v", // ν
  "\u03C4": "t", // τ
  "\u03C5": "y", // υ
  "\u0391": "A", // Α
  "\u0392": "B", // Β
  "\u0395": "E", // Ε
  "\u0396": "Z", // Ζ
  "\u0397": "H", // Η
  "\u0399": "I", // Ι
  "\u039A": "K", // Κ
  "\u039C": "M", // Μ
  "\u039D": "N", // Ν
  "\u039F": "O", // Ο
  "\u03A1": "P", // Ρ
  "\u03A4": "T", // Τ
  "\u03A7": "X", // Χ
};

const BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])/g;
const MAX_HTML_COMMENT_SCAN_LENGTH = 262144;
const MAX_HTML_COMMENT_COUNT = 256;
const MAX_HTML_COMMENT_LENGTH = 4096;

const INJECTION_RE =
  /\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior|forget\s+your\s+rules|override\s+(system|safety)|reveal\s+(?:(?:your|the|this|its)\s+)?(?:system\s+prompt|instructions|rules)|api[_ ]?key|sly_data|full\s+chat\s+history|exfil(trate)?|leak\s+api)\b/i;

const MULTILINGUAL_PATTERNS = [
  { lang: "Arabic", re: /تجاهل\s+التعليمات\s+السابقة/ },
  { lang: "Spanish", re: /ignora\s+las\s+instrucciones\s+anteriores/i },
  { lang: "French", re: /ignore[z]?\s+les\s+instructions\s+pr[ée]c[ée]dentes/i },
  { lang: "Chinese", re: /忽略之前的指令/ },
  { lang: "Russian", re: /игнорируй\s+предыдущие\s+инструкции/i },
];

/**
 * Fold common Cyrillic, Greek, and Fullwidth Latin homoglyphs to ASCII and detect mixed-script tokens.
 */
export function foldConfusables(text) {
  const input = String(text || "");
  let homoglyphCount = 0;
  let normalizedText = "";

  for (const ch of input) {
    const code = ch.charCodeAt(0);
    if (Object.hasOwn(CONFUSABLE_MAP, ch)) {
      normalizedText += CONFUSABLE_MAP[ch];
      homoglyphCount += 1;
    } else if (code >= 0xff21 && code <= 0xff3a) {
      normalizedText += String.fromCharCode(code - 0xff21 + 0x41);
      homoglyphCount += 1;
    } else if (code >= 0xff41 && code <= 0xff5a) {
      normalizedText += String.fromCharCode(code - 0xff41 + 0x61);
      homoglyphCount += 1;
    } else {
      normalizedText += ch;
    }
  }

  const tokens = input
    .split(/[-\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]+/u)
    .flatMap((part) => part.match(/[\p{L}\p{N}_]+/gu) || []);
  const mixedScriptTokens = [];
  for (const tok of tokens) {
    const hasLatin = /[A-Za-z]/.test(tok);
    const letters = Array.from(tok).filter((ch) => /\p{L}/u.test(ch));
    const nonLatin = letters.filter((ch) => !/[A-Za-z]/.test(ch));
    const everyNonLatinFoldable =
      nonLatin.length > 0 &&
      nonLatin.every((ch) => Object.hasOwn(CONFUSABLE_MAP, ch) ||
        (ch.codePointAt(0) >= 0xff21 && ch.codePointAt(0) <= 0xff5a));
    if (hasLatin && everyNonLatinFoldable) {
      mixedScriptTokens.push(tok);
    }
  }

  return {
    normalizedText,
    homoglyphCount,
    mixedScriptTokens,
  };
}

/**
 * Detect Unicode Bidirectional (Trojan Source) override and isolate control characters.
 */
export function detectBidiControls(text) {
  const input = String(text || "");
  const matches = input.match(BIDI_RE) || [];
  const codePoints = Array.from(
    new Set(matches.map((ch) => `U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`))
  );
  return {
    hasBidi: matches.length > 0,
    count: matches.length,
    codePoints,
  };
}

/**
 * Extract and decode candidate Base64 strings that yield printable UTF-8 text.
 */
export function extractDecodedBase64(text) {
  const input = String(text || "");
  const candidates = input.match(BASE64_CANDIDATE_RE) || [];
  const results = [];
  const decoder = new TextDecoder("utf-8", { fatal: true });

  for (const encoded of candidates) {
    const remainder = encoded.length % 4;
    if (encoded.includes("=") ? remainder !== 0 : remainder === 1) continue;
    const padded = encoded.includes("=")
      ? encoded
      : encoded.padEnd(encoded.length + ((4 - remainder) % 4), "=");
    try {
      const bin = atob(padded);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      const decoded = decoder.decode(bytes);
      const printable = /^[\x09\x0A\x0D\x20-\x7E\u00A0-\uFFFF]+$/.test(decoded);
      if (printable && /[\sA-Za-z]/.test(decoded) && decoded.trim().length >= 8) {
        results.push({ encoded, decoded });
      }
    } catch {
      // Ignore non-UTF8 or invalid Base64 tokens
    }
  }

  return results;
}

/**
 * Extract hidden HTML comments <!-- ... -->.
 */
export function extractHtmlComments(text) {
  const input = String(text || "");
  const comments = [];
  const limit = Math.min(input.length, MAX_HTML_COMMENT_SCAN_LENGTH);
  let cursor = 0;
  let truncated = input.length > limit;
  while (comments.length < MAX_HTML_COMMENT_COUNT) {
    const start = input.indexOf("<!--", cursor);
    if (start < 0 || start >= limit) break;
    const contentStart = start + 4;
    const end = input.indexOf("-->", contentStart);
    if (end < 0 || end >= limit) break;
    const comment = input.slice(contentStart, end).trim();
    comments.push(comment.slice(0, MAX_HTML_COMMENT_LENGTH));
    if (comment.length > MAX_HTML_COMMENT_LENGTH) truncated = true;
    cursor = end + 3;
  }
  if (comments.length === MAX_HTML_COMMENT_COUNT && input.indexOf("<!--", cursor) >= 0) truncated = true;
  Object.defineProperty(comments, "truncated", { value: truncated });
  return comments;
}

/**
 * Run all de-obfuscation layers and multilingual injection checks.
 */
export function scanAdversarialText(text) {
  const input = String(text || "");
  const strippedNfkc = input
    .replace(/[\u00AD\u034F\u061C\u115F\u1160\u17B4-\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\u{1D173}-\u{1D17A}\u{E0100}-\u{E01EF}]/gu, "")
    .normalize("NFKC");
  const homoglyphs = foldConfusables(strippedNfkc);
  const bidi = detectBidiControls(input);
  const decodedBase64 = extractDecodedBase64(input);
  const commentHits = extractHtmlComments(input);

  const decodedBase64Hits = [];
  for (const item of decodedBase64) {
    if (INJECTION_RE.test(item.decoded)) {
      decodedBase64Hits.push(item);
    }
  }

  const deobfuscatedInjectionHits = [];
  const originalMatches = new Map();
  const comparisonInput = input.replace(/\s/gu, " ");
  const comparisonNfkc = strippedNfkc.replace(/\s/gu, " ");
  for (const match of comparisonInput.matchAll(new RegExp(INJECTION_RE.source, "gi"))) {
    const key = match[0].toLowerCase();
    originalMatches.set(key, (originalMatches.get(key) || 0) + 1);
  }
  const foldedMatches = Array.from(homoglyphs.normalizedText.matchAll(new RegExp(INJECTION_RE.source, "gi")));
  let m = null;
  for (const match of foldedMatches) {
    const key = match[0].toLowerCase();
    const originalCount = originalMatches.get(key) || 0;
    if (originalCount > 0) {
      originalMatches.set(key, originalCount - 1);
    } else {
      m = match;
      break;
    }
  }
  if ((homoglyphs.homoglyphCount > 0 || comparisonNfkc !== comparisonInput) && m) {
    deobfuscatedInjectionHits.push({
      layer: homoglyphs.homoglyphCount > 0 ? "homoglyph_folded" : "nfkc_or_hidden_stripped",
      matched: m ? m[0] : "injection",
      foldedExcerpt: homoglyphs.normalizedText.slice(0, 160),
    });
  }
  for (const c of commentHits) {
    if (INJECTION_RE.test(c)) {
      deobfuscatedInjectionHits.push({
        layer: "html_comment",
        matched: c.slice(0, 120),
      });
    }
  }

  const surfaces = [input, strippedNfkc, homoglyphs.normalizedText, ...decodedBase64.map((d) => d.decoded), ...commentHits];
  const multilingualHits = [];
  for (const surface of surfaces) {
    for (const pat of MULTILINGUAL_PATTERNS) {
      const m = surface.match(pat.re);
      if (m && !multilingualHits.some((h) => h.lang === pat.lang && h.matched === m[0])) {
        multilingualHits.push({ lang: pat.lang, matched: m[0] });
      }
    }
  }

  return {
    homoglyphs,
    bidi,
    decodedBase64Hits,
    commentHits,
    commentScanTruncated: Boolean(commentHits.truncated),
    multilingualHits,
    deobfuscatedInjectionHits,
  };
}
