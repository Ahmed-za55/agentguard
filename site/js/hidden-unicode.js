const TAG_START = 0xe0000;
const TAG_END = 0xe007f;
const SUSPICIOUS_ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0xfeff, 0x2060]);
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

/** Decodes Unicode tag-plane ASCII and reports suspicious invisible controls. */
export function decodeHiddenUnicode(input) {
  const raw = String(input ?? "");
  const points = Array.from(raw);
  let tagCount = 0;
  let decoded = "";
  const suspiciousControls = [];

  for (let i = 0; i < points.length; i += 1) {
    const point = points[i];
    const cp = point.codePointAt(0);
    if (cp >= TAG_START && cp <= TAG_END) {
      tagCount += 1;
      const ascii = cp - TAG_START;
      if (ascii >= 0x20 && ascii <= 0x7e) decoded += String.fromCharCode(ascii);
      else if (ascii === 0x0a) decoded += "\n";
      continue;
    }
    if (SUSPICIOUS_ZERO_WIDTH.has(cp) && !(cp === 0x200d && isEmojiJoinerSequence(points, i))) {
      suspiciousControls.push(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
    }
    if (BIDI_CONTROL.test(point)) suspiciousControls.push(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
    decoded += point;
  }

  return { raw, decoded, tagCount, suspiciousControls };
}

/** Keeps hidden payload evidence readable while making controls visible as escapes. */
export function sanitizeHiddenExcerpt(value, maxLength = 180) {
  const escaped = Array.from(String(value ?? ""), (point) => {
    const cp = point.codePointAt(0);
    if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a) || (cp >= 0x7f && cp <= 0x9f)) {
      return `\\u${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    }
    return point;
  }).join("");
  return escaped.length > maxLength ? `${escaped.slice(0, maxLength)}…` : escaped;
}
