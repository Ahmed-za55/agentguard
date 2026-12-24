const TAG_START = 0xe0000;
const TAG_END = 0xe007f;
const SUSPICIOUS_ZERO_WIDTH = new Set([
  0x00ad, 0x034f, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0xfeff, 0x2060,
  0x2061, 0x2062, 0x2063, 0x2064,
]);
const BIDI_CONTROL = /[\u202a-\u202e\u2066-\u2069]/u;
const EXTENDED_PICTOGRAPHIC = /\p{Extended_Pictographic}/u;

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

/** Escapes controls and caps evidence to at most maxLength output characters. */
export function sanitizeHiddenExcerpt(value, maxLength = 120) {
  const points = Array.from(String(value ?? ""));
  const tokens = points.map((point, index) => {
    const cp = point.codePointAt(0);
    const variationSelector = (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
    const ordinaryEmojiSelector = cp === 0xfe0f && isEmojiPresentationSelector(points, index);
    const ordinaryEmojiJoiner = cp === 0x200d && isEmojiJoinerSequence(points, index);
    const unsafeFormat =
      (cp >= TAG_START + 1 && cp <= TAG_END) ||
      (SUSPICIOUS_ZERO_WIDTH.has(cp) && !(cp === 0x200d && ordinaryEmojiJoiner)) ||
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) ||
      (variationSelector && !ordinaryEmojiSelector);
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
  let decodedPayload = "";
  let hiddenCodepointCount = 0;
  let tagCount = 0;
  let variationSelectorCount = 0;
  let zeroWidthCount = 0;
  let bidiControlCount = 0;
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
    if (cp >= TAG_START + 1 && cp <= TAG_END) {
      noteHidden(point);
      tagCount += 1;
      const ascii = cp - TAG_START;
      if (ascii >= 0x20 && ascii <= 0x7e) {
        const character = String.fromCharCode(ascii);
        decoded += character;
        decodedPayload += character;
      } else if (ascii === 0x0a) {
        decoded += "\n";
        decodedPayload += "\n";
      }
      continue;
    }

    const variationSelector = (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
    const ordinaryEmojiSelector = cp === 0xfe0f && isEmojiPresentationSelector(points, i);
    if (variationSelector && !ordinaryEmojiSelector) {
      noteHidden(point);
      variationSelectorCount += 1;
      continue;
    }

    if (SUSPICIOUS_ZERO_WIDTH.has(cp) && !(cp === 0x200d && isEmojiJoinerSequence(points, i))) {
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
  }

  return {
    raw,
    stripped: strippedText,
    strippedText,
    decoded,
    decodedPayload,
    hadHiddenCodepoints: hiddenCodepointCount > 0,
    hiddenCodepointCount,
    tagCount,
    variationSelectorCount,
    zeroWidthCount,
    bidiControlCount,
    suspiciousControls,
    excerpt: sanitizeHiddenExcerpt(decoded, 120),
  };
}
