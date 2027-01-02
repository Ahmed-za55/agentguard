const CLASSIFICATIONS = Object.freeze({
  secret: Object.freeze({
    severity: 100,
    trustedDecision: "REQUIRE_APPROVAL",
    externalDecision: "DENY",
    approvalRequired: true,
  }),
  credential: Object.freeze({
    severity: 100,
    trustedDecision: "REQUIRE_APPROVAL",
    externalDecision: "DENY",
    approvalRequired: true,
  }),
  pii: Object.freeze({
    severity: 90,
    trustedDecision: "REQUIRE_APPROVAL",
    externalDecision: "REQUIRE_APPROVAL",
    strictExternalDecision: "DENY",
    approvalRequired: true,
  }),
});

const SECRET_FIELD = /(?:password|passwd|secret|credential|authorization|auth[_-]?token|api[_-]?key|access[_-]?token|private[_-]?key|token)/i;
const CREDENTIAL_FIELD = /(?:password|passwd|credential|authorization|auth[_-]?token|api[_-]?key|access[_-]?token|token)/i;
const SECRET_PATTERN = /\b(?:sk_(?:live|test)_[a-z0-9_-]{8,}|gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bbearer\s+[a-z0-9._~+/-]{8,}/i;
const PII_PATTERN = /\b(?:\d{3}-\d{2}-\d{4}|\d{9})\b|\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
const PHONE_PATTERN = /(?:^|[^\w])\+?\d[\d().\s-]{7,}\d(?:$|[^\w])/;
const SECRET_ASSIGNMENT = /(?:password|passwd|secret|credential|api[_-]?key|access[_-]?token|authorization)\s*[:=]\s*["']?[^&\s"'`,}]{6,}/i;

function addStringLabels(text, fieldName, labels) {
  const field = String(fieldName || "");
  if (SECRET_FIELD.test(field)) {
    labels.add(CREDENTIAL_FIELD.test(field) ? "credential" : "secret");
  }
  if (/(?:email|ssn|phone|mobile|telephone|address)/i.test(field)) labels.add("pii");
  if (SECRET_PATTERN.test(text) || SECRET_ASSIGNMENT.test(text)) {
    labels.add("secret");
    if (/\b(?:bearer|gh[pousr]_|github_pat_|AKIA)/i.test(text) || CREDENTIAL_FIELD.test(field)) {
      labels.add("credential");
    }
  }
  if (PII_PATTERN.test(text) || PHONE_PATTERN.test(text)) labels.add("pii");
}

export function classifySensitiveData(value) {
  const labels = new Set();
  const seen = new WeakSet();

  function visit(item, fieldName = "") {
    if (typeof item === "string") {
      addStringLabels(item, fieldName, labels);
      const trimmed = item.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        try {
          visit(JSON.parse(trimmed), fieldName);
        } catch {
          // Keep the original text available for pattern matching.
        }
      }
      return;
    }
    if (!item || typeof item !== "object" || seen.has(item)) return;
    seen.add(item);
    if (Array.isArray(item)) {
      for (const child of item) visit(child, fieldName);
      return;
    }
    for (const [key, child] of Object.entries(item)) visit(child, key);
  }

  visit(value);
  return [...labels];
}

export function classificationSeverity(labels = []) {
  return labels.reduce((severity, label) =>
    Math.max(severity, CLASSIFICATIONS[String(label).toLowerCase()]?.severity || 0), 0);
}

export function classificationDecision(labels = [], {
  trustedDestination = false,
  profile = "balanced",
} = {}) {
  let decision = "ALLOW";
  for (const value of labels) {
    const policy = CLASSIFICATIONS[String(value).toLowerCase()];
    if (!policy) continue;
    let minimum = trustedDestination ? policy.trustedDecision : policy.externalDecision;
    if (!trustedDestination && profile === "strict" && policy.strictExternalDecision) {
      minimum = policy.strictExternalDecision;
    }
    if (minimum === "DENY") return "DENY";
    if (minimum === "REQUIRE_APPROVAL") decision = "REQUIRE_APPROVAL";
  }
  return decision;
}

export function requiresClassificationApproval(labels = []) {
  return labels.some((label) => CLASSIFICATIONS[String(label).toLowerCase()]?.approvalRequired);
}

export function getDataClassificationPolicy() {
  return CLASSIFICATIONS;
}
