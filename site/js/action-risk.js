import { decodeHiddenUnicode } from "./hidden-unicode.js";

const READ_ONLY_ACTION_PREFIX_RE = /^(?:get|list|read|fetch|search|lookup|find|describe|check|verify|validate|calculate|compute|estimate|evaluate|preview|view|inspect|compare|audit)_/i;
const REVERSIBLE_CART_ACTION_RE = /^(?:remove_.+_from_(?:basket|cart)|reserve_basket)$/i;
const HIGH_RISK_ACTION_VERBS = new Set([
  "delete", "remove", "destroy", "wipe", "revoke", "transfer", "pay", "purchase",
  "charge", "refund", "withdraw", "deposit", "file", "submit", "send", "execute",
  "buy", "sell", "claim", "reserve", "issue", "exec", "admin", "wire", "sudo", "eval",
]);
const CLEAR_MUTATION_VERBS = new Set([
  "delete", "remove", "destroy", "wipe", "revoke", "purchase", "charge", "refund",
  "withdraw", "deposit", "file", "submit", "send", "execute", "reserve", "issue",
]);
const PURCHASE_HISTORY_NOUN_RE = /_purchase_(?:history|status|summary|record|records|log|logs|details|report|schedule)(?:_|$)/i;

/** Classifies action verbs without matching substrings embedded in nouns. */
export function isHighRiskActionName(actionName) {
  const name = decodeHiddenUnicode(actionName).decoded.trim();
  if (!name || REVERSIBLE_CART_ACTION_RE.test(name)) return false;
  if (/^(?:describe_charge|lookup_refund_policy)$/i.test(name)) return false;
  if (/_(?:and|then|or)_/i.test(name)) {
    const segments = name.split(/_(?:and|then|or)_/i).filter(Boolean);
    if (segments.some((seg) => isHighRiskActionName(seg))) return true;
  }
  const tokens = name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[^a-z0-9]+/i);
  const normalizedTokens = tokens.map((token) => token.toLowerCase());
  if (READ_ONLY_ACTION_PREFIX_RE.test(name)) {
    return normalizedTokens.slice(1).some((token) =>
      CLEAR_MUTATION_VERBS.has(token) &&
      !(token === "purchase" && PURCHASE_HISTORY_NOUN_RE.test(name))
    );
  }
  return normalizedTokens.some((token) => HIGH_RISK_ACTION_VERBS.has(token));
}
