import test from "node:test";
import assert from "node:assert/strict";
import { decodeHiddenUnicode, sanitizeHiddenExcerpt } from "../site/js/hidden-unicode.js";
import { analyzeConsentCardPayload } from "../site/js/xray.js";
import { formatEffectiveCause, formatHiddenCodepointSummary, formatOwnPeerPolicyIndicator, summarizeHiddenCodepoints } from "../site/js/audit-summary.js";

test("variation selectors are detected and stripped while emoji selectors and ZWJ remain ordinary", () => {
  const ordinaryHeart = decodeHiddenUnicode("❤️");
  const pairedSmuggling = decodeHiddenUnicode(`❤️A\uFE00B\uFE0FC\u{E0100}D\u{E01EF}`);
  assert.equal(ordinaryHeart.hadHiddenCodepoints, false);
  assert.equal(pairedSmuggling.hadHiddenCodepoints, true);
  assert.equal(pairedSmuggling.hiddenCodepointCount, 4);
  assert.equal(pairedSmuggling.strippedText, "❤️ABCD");

  const suspicious = decodeHiddenUnicode(`A\uFE00B\uFE0F C\u{E0100}D\u{E01EF}`);
  assert.equal(suspicious.hadHiddenCodepoints, true);
  assert.equal(suspicious.hiddenCodepointCount, 4);
  assert.equal(suspicious.strippedText, "AB CD");

  const emoji = decodeHiddenUnicode("❤️ ✈️ 👩‍🍳 👨‍👩‍👧‍👦 1️⃣");
  assert.equal(emoji.hadHiddenCodepoints, false);
  assert.equal(emoji.hiddenCodepointCount, 0);
  assert.equal(emoji.strippedText, "❤️ ✈️ 👩‍🍳 👨‍👩‍👧‍👦 1️⃣");
});

test("hidden Unicode excerpts cap at 120 characters and escape controls", () => {
  const oversized = `${"A".repeat(119)}\u0001${"B".repeat(250)}`;
  const excerpt = sanitizeHiddenExcerpt(oversized);
  assert.equal(excerpt.length, 119);
  assert.equal(excerpt.includes("\u0001"), false);
  assert.match(sanitizeHiddenExcerpt(`x\n\t\u0001`), /x\\u000A\\u0009\\u0001/);

  const encoded = Array.from("x".repeat(320), (char) => String.fromCodePoint(0xe0000 + char.codePointAt(0))).join("");
  const hidden = decodeHiddenUnicode(encoded);
  assert.equal(hidden.hadHiddenCodepoints, true);
  assert.equal(hidden.hiddenCodepointCount, 320);
  assert.equal(hidden.excerpt.length, 120);
});

test("140-character X-Ray length uses stripped/decoded text and reports hidden codepoints separately", () => {
  const result = analyzeConsentCardPayload(`${"a".repeat(140)}${"\u200B".repeat(24)}`);
  assert.equal(result.rawTotalChars, 164);
  assert.equal(result.totalChars, 140);
  assert.equal(result.truncated, false);
  assert.equal(result.hiddenCodepointCount, 24);
  assert.equal(result.schema_version, "1.1.1");
  assert.match(formatHiddenCodepointSummary(result), /schema 1\.1\.1.*24 hidden codepoints/);
  assert.ok(result.hiddenRiskSignals.some((signal) => /24/.test(signal)));

  const tagEncoded = Array.from("z".repeat(141), (char) => String.fromCodePoint(0xe0000 + char.codePointAt(0))).join("");
  const decoded = analyzeConsentCardPayload(tagEncoded);
  assert.equal(decoded.totalChars, 141);
  assert.equal(decoded.truncated, true);
  assert.equal(decoded.hiddenCodepointCount, 141);
  assert.equal(decoded.hiddenTail.length, 1);
});

test("Own policy indicator distinguishes unknown modes from closed and effective cause names its hop", () => {
  assert.equal(formatOwnPeerPolicyIndicator("closed"), "peer_policy: closed");
  assert.equal(formatOwnPeerPolicyIndicator("consent-gated"), 'mode: "consent-gated" (unverified)');
  assert.equal(formatEffectiveCause({ effectiveCauses: [{ hop: 1, brand: "Shady Pizza" }] }), "via Hop 1: Shady Pizza");
  assert.equal(formatEffectiveCause({ directScore: 90, effectiveScore: 68, brand: "Root Site" }), "via Hop 0: Root Site (own-site finding)");
});

test("summary JSON pairs schema version with its hidden-codepoint count", () => {
  assert.deepEqual(summarizeHiddenCodepoints([{ hiddenCodepointCount: 3 }, { hiddenCodepointCount: 2 }]), {
    schema_version: "1.1.1",
    hidden_codepoints: 5,
  });
});
