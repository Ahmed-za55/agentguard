const TAG_START = 0xe0000;
const TAG_END = 0xe007f;
const SUSPICIOUS_ZERO_WIDTH = new Set([
  0x00ad, 0x034f, 0x180b, 0x180c, 0x180d, 0x180e, 0x180f, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0xfeff, 0x2060,
  0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x2061, 0x2062, 0x2063, 0x2064,
  0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f,
  0x1d173, 0x1d174, 0x1d175, 0x1d176, 0x1d177, 0x1d178, 0x1d179, 0x1d17a,
  0x3164, 0xffa0,
]);
const BIDI_CONTROL = /[\u202a-\u202e\u2066-\u2069]/u;
const EXTENDED_PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
const SCRIPT_LETTER = /[\p{L}\p{M}]/u;
const SCRIPT_JOINER_REQUIRED = /[\u0600-\u06FF\u0900-\u0DFF]/u;
const ARABIC_SCRIPT = /\p{Script=Arabic}/u;
const EXACT_RGI_FLAGS = new Set([
  "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
  "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
  "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
]);

function isScriptJoinerAllowed(points, index) {
  if (index === 0 || index === points.length - 1) return false;
  const joiner = points[index];
  const left = points[index - 1];
  const right = points[index + 1];
  if (!SCRIPT_LETTER.test(left) || !SCRIPT_LETTER.test(right)) return false;
  if (joiner === "\u200C" || joiner === "\u200D") {
    return SCRIPT_JOINER_REQUIRED.test(left) && SCRIPT_JOINER_REQUIRED.test(right);
  }
  return false;
}

function isAllowedVariationSelector(points, index) {
  const cp = points[index]?.codePointAt(0);
  if (!(cp >= 0xe0100 && cp <= 0xe01ef)) return false;
  const previous = points[index - 1];
  if (!previous) return false;
  return /\p{Script=Han}/u.test(previous);
}

function isRgiTagSequencePoint(points, index) {
  const codePoint = points[index]?.codePointAt(0);
  if (!(codePoint >= TAG_START + 1 && codePoint <= TAG_END)) return false;
  for (let start = Math.max(0, index - 6); start <= index; start += 1) {
    if (start + 7 <= points.length && EXACT_RGI_FLAGS.has(points.slice(start, start + 7).join(""))) {
      return index >= start && index < start + 7;
    }
  }
  return false;
}

function isEmojiJoinerSequence(points, index) {
  let left = index - 1;
  let right = index + 1;
  while (left >= 0 && /\p{Emoji_Modifier}/u.test(points[left])) left -= 1;
  if (left >= 0 && points[left] === "\uFE0F") left -= 1;
  while (right < points.length && /\p{Emoji_Modifier}/u.test(points[right])) right += 1;
  if (points[right] === "\uFE0F") right += 1;
  return left >= 0 && right < points.length && EXTENDED_PICTOGRAPHIC.test(points[left]) && EXTENDED_PICTOGRAPHIC.test(points[right]);
}

function isEmojiPresentationSelector(points, index) {
  if (index === 0) return false;
  const previous = points[index - 1];
  const next = points[index + 1];
  return EXTENDED_PICTOGRAPHIC.test(previous) || (/[0-9#*]/u.test(previous) && next === "\u20e3");
}

function isArabicLetterMarkAllowed(points, index) {
  return ARABIC_SCRIPT.test(points[index - 1] || "") || ARABIC_SCRIPT.test(points[index + 1] || "");
}

/** Escapes controls and caps evidence to at most maxLength output characters. */
export function sanitizeHiddenExcerpt(value, maxLength = 120) {
  const points = Array.from(String(value ?? ""));
  const tokens = points.map((point, index) => {
    const cp = point.codePointAt(0);
    const variationSelector = (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
    const ordinaryEmojiSelector = cp === 0xfe0f && isEmojiPresentationSelector(points, index);
    const ordinaryEmojiJoiner = cp === 0x200d && isEmojiJoinerSequence(points, index);
    const scriptJoiner = (cp === 0x200c || cp === 0x200d) && isScriptJoinerAllowed(points, index);
    const allowedVariation = isAllowedVariationSelector(points, index);
    const rgiTagSequence = isRgiTagSequencePoint(points, index);
    const unsafeFormat =
      ((cp >= TAG_START + 1 && cp <= TAG_END) && !rgiTagSequence) ||
      (SUSPICIOUS_ZERO_WIDTH.has(cp) && !(cp === 0x200d && (ordinaryEmojiJoiner || scriptJoiner)) && !(cp === 0x200c && scriptJoiner)) ||
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) ||
      (variationSelector && !ordinaryEmojiSelector && !allowedVariation);
    if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || unsafeFormat) {
      return `\\u${cp.toString(16).toUpperCase().padStart(cp > 0xffff ? 6 : 4, "0")}`;
    }
    return point;
  });
  let excerpt = "";
  for (const token of tokens) {
    if (excerpt.length + token.length > maxLength) break;
    excerpt += token;
  }
  return excerpt;
}

/** Decodes Unicode Tags and strips other invisible controls from analysis text. */
export function decodeHiddenUnicode(input) {
  const raw = String(input ?? "");
  const points = Array.from(raw);
  let decoded = "";
  let strippedText = "";
  let matchingText = "";
  let decodedPayload = "";
  let hiddenCodepointCount = 0;
  let tagCount = 0;
  let variationSelectorCount = 0;
  let zeroWidthCount = 0;
  let bidiControlCount = 0;
  let lrmRlmCount = 0;
  const suspiciousControls = [];

  const noteHidden = (point) => {
    hiddenCodepointCount += 1;
    if (suspiciousControls.length < 8) {
      suspiciousControls.push(`U+${point.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`);
    }
  };

  for (let i = 0; i < points.length; i += 1) {
    const point = points[i];
    const cp = point.codePointAt(0);
    if (point === "\u{1F3F4}") {
      const sequence = points.slice(i, i + 7).join("");
      if (EXACT_RGI_FLAGS.has(sequence)) {
        decoded += sequence;
        strippedText += sequence;
        i += 6;
        continue;
      }
    }
    if (cp >= TAG_START + 1 && cp <= TAG_END) {
      noteHidden(point);
      tagCount += 1;
      const ascii = cp - TAG_START;
      if (ascii >= 0x20 && ascii <= 0x7e) {
        const character = String.fromCharCode(ascii);
        decoded += character;
        matchingText += character;
        decodedPayload += character;
      } else if (ascii === 0x0a) {
        decoded += "\n";
        matchingText += "\n";
        decodedPayload += "\n";
      }
      continue;
    }

    const variationSelector = (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
    const ordinaryEmojiSelector = cp === 0xfe0f && isEmojiPresentationSelector(points, i);
    if (variationSelector && !ordinaryEmojiSelector && !isAllowedVariationSelector(points, i)) {
      noteHidden(point);
      variationSelectorCount += 1;
      continue;
    }
    if (cp >= 0xe0100 && cp <= 0xe01ef) {
      decoded += point;
      strippedText += point;
      continue;
    }

    if (cp === 0x200e || cp === 0x200f) {
      lrmRlmCount += 1;
      decoded += point;
      strippedText += point;
      matchingText += point;
      continue;
    }

    if (cp === 0x061c && isArabicLetterMarkAllowed(points, i)) {
      decoded += point;
      strippedText += point;
      matchingText += point;
      continue;
    }

    if (
      SUSPICIOUS_ZERO_WIDTH.has(cp) &&
      !((cp === 0x200d || cp === 0x200c) && isScriptJoinerAllowed(points, i)) &&
      !(cp === 0x200d && isEmojiJoinerSequence(points, i))
    ) {
      noteHidden(point);
      zeroWidthCount += 1;
      continue;
    }
    if (BIDI_CONTROL.test(point)) {
      noteHidden(point);
      bidiControlCount += 1;
      continue;
    }

    decoded += point;
    strippedText += point;
    if (cp < 0xe0100 || cp > 0xe01ef) matchingText += point;
  }

  return {
    raw,
    stripped: strippedText,
    strippedText,
    matchingText,
    decoded,
    decodedPayload,
    hadHiddenCodepoints: hiddenCodepointCount > 0,
    hiddenCodepointCount,
    tagCount,
    variationSelectorCount,
    zeroWidthCount,
    bidiControlCount,
    lrmRlmCount,
    suspiciousControls,
    excerpt: sanitizeHiddenExcerpt(decoded, 120),
  };
}
