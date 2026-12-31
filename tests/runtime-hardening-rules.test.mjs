import test from "node:test";
import assert from "node:assert/strict";
import { auditActionBridge } from "../site/js/bridge-auditor.js";

async function scanCode(code) {
  const base = "https://adv.test/app/";
  const files = {
    "https://adv.test/app/bridge/action-bridge.html": "<html></html>",
    "https://adv.test/app/bridge/agent-manifest.json": JSON.stringify({ actions: { module: "./bridge-actions.js" } }),
    "https://adv.test/app/bridge/bridge-actions.js":
      'actions.register({ name: "r", effect: "read", availability: "bridge", callerOrigins: ["https://ok.test"] });\n' + code,
  };
  const fetchImpl = async (url) => files[url]
    ? { ok: true, status: 200, url, headers: new Headers({ "content-type": "application/javascript" }), text: async () => files[url] }
    : { ok: false, status: 404, url, headers: new Headers(), text: async () => "" };
  return auditActionBridge(base, { actions: { bridge: "./bridge/action-bridge.html" } }, fetchImpl);
}

test("AW-12 TP: detects fail-open missing onConsent returning allow", async () => {
  const r = await scanCode('function requestConsent(cfg) { if (!cfg.onConsent) return "allow"; return cfg.onConsent(); }');
  assert.ok(r.findings.some((f) => f.ruleId === "BRIDGE-CONSENT-FAIL-OPEN" && f.confidence === "potential"));
});

test("AW-12 TN: does not flag fail-closed missing onConsent returning deny", async () => {
  const r = await scanCode('function requestConsent(cfg) { if (!cfg.onConsent) return "deny"; return cfg.onConsent(); }');
  assert.ok(!r.findings.some((f) => f.ruleId === "BRIDGE-CONSENT-FAIL-OPEN"));
});

test("AW-12 TN: ignores fail-open pattern inside string literal or comment", async () => {
  const r = await scanCode('const msg = "if (!cfg.onConsent) return allow"; // if (!cfg.onConsent) return "allow";');
  assert.ok(!r.findings.some((f) => f.ruleId === "BRIDGE-CONSENT-FAIL-OPEN"));
});

test("AW-15 TP: detects optional conditional integrity check", async () => {
  const r = await scanCode('async function load(spec) { if (spec.integrity) { await verify(spec.integrity); } return run(spec); }');
  assert.ok(r.findings.some((f) => f.ruleId === "BRIDGE-INTEGRITY-OPTIONAL" && f.confidence === "potential"));
});

test("AW-15 TN: does not flag fail-closed required integrity check", async () => {
  const r = await scanCode('async function load(spec) { if (!spec.integrity) throw new Error("missing"); await verify(spec.integrity); return run(spec); }');
  assert.ok(!r.findings.some((f) => f.ruleId === "BRIDGE-INTEGRITY-OPTIONAL"));
});

test("AW-15 TN: ignores optional integrity pattern inside comment", async () => {
  const r = await scanCode('// if (spec.integrity) { verify(); }\nconst ok = true;');
  assert.ok(!r.findings.some((f) => f.ruleId === "BRIDGE-INTEGRITY-OPTIONAL"));
});
