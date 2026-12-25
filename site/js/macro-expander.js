const MAX_EXPANDED_TEXT_LENGTH = 65536;
const PLACEHOLDER_RE = /\{([A-Za-z0-9_.-]+)\}/g;

function ownStringMap(value) {
  const map = Object.create(null);
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [key, replacement] of Object.entries(value)) {
      map[key] = replacement;
    }
  }
  return map;
}

export function safeString(value) {
  if (value == null) return "";
  if (typeof value === "object") {
    try {
      const json = JSON.stringify(value);
      return typeof json === "string" ? json : "";
    } catch {
      return "";
    }
  }
  try {
    return String(value);
  } catch {
    return "";
  }
}

function boundedString(value) {
  const text = safeString(value);
  return {
    text: text.slice(0, MAX_EXPANDED_TEXT_LENGTH),
    truncated: text.length > MAX_EXPANDED_TEXT_LENGTH,
  };
}

function expandPlaceholders(text, replacements) {
  const parts = [];
  let length = 0;
  let cursor = 0;
  let changed = false;
  let truncated = false;

  const append = (value) => {
    if (length >= MAX_EXPANDED_TEXT_LENGTH) {
      if (value.length > 0) truncated = true;
      return;
    }
    const remaining = MAX_EXPANDED_TEXT_LENGTH - length;
    if (value.length > remaining) truncated = true;
    const part = value.slice(0, remaining);
    parts.push(part);
    length += part.length;
  };

  for (const match of text.matchAll(PLACEHOLDER_RE)) {
    append(text.slice(cursor, match.index));
    cursor = match.index + match[0].length;
    if (Object.hasOwn(replacements, match[1])) {
      changed = true;
      append(safeString(replacements[match[1]]));
    } else {
      append(match[0]);
    }
  }
  append(text.slice(cursor));
  return { text: parts.join(""), changed, truncated };
}

/** Match kernel.js: whole-value replacement_values precede replacement_strings placeholders. */
export function expandCommonDefsText(rawText, commondefs) {
  const strings = ownStringMap(commondefs?.replacement_strings);
  const values = ownStringMap(commondefs?.replacement_values);
  const placeholders = Object.assign(Object.create(null), values, strings);
  const boundedRaw = boundedString(rawText || "");
  let current = boundedRaw.text;
  let truncated = boundedRaw.truncated;
  const trimmed = current.trim();

  if (trimmed && Object.hasOwn(values, trimmed)) {
    const wholeValue = boundedString(values[trimmed]);
    current = wholeValue.text;
    truncated ||= wholeValue.truncated;
  }

  for (let pass = 0; pass < 5; pass += 1) {
    const next = expandPlaceholders(current, placeholders);
    current = next.text;
    truncated ||= next.truncated;
    if (!next.changed) break;
  }

  return { text: current, truncated };
}
