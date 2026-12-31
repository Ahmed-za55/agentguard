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

test("9-case adversarial sink & postMessage matrix (all static detections marked potential)", async () => {
  const c1 = await scanCode("el.innerHTML = new URLSearchParams(location.search).get('q');");
  const f1 = c1.findings.find((f) => f.ruleId === "BRIDGE-DOM-XSS");
  assert.ok(f1);
  assert.equal(f1.confidence, "potential");

  const c2 = await scanCode('el.insertAdjacentHTML("beforeend", event.data.html);');
  assert.ok(c2.findings.some((f) => f.ruleId === "BRIDGE-DOM-XSS" && f.confidence === "potential"));

  const c3 = await scanCode("el.textContent = new URLSearchParams(location.search).get('q');");
  assert.ok(!c3.findings.some((f) => f.ruleId === "BRIDGE-DOM-XSS"));

  const c4 = await scanCode('// el.innerHTML = bad;\nconst note = "Avoid el.innerHTML = x";');
  assert.ok(!c4.findings.some((f) => f.ruleId === "BRIDGE-DOM-XSS"));

  const c5 = await scanCode('window.parent.postMessage({ ok: true }, "*");');
  assert.ok(c5.findings.some((f) => f.ruleId === "BRIDGE-POSTMESSAGE-WILDCARD" && f.confidence === "potential"));

  const c6 = await scanCode('window.parent.postMessage({ ok: true }, "https://ok.test");');
  assert.ok(!c6.findings.some((f) => f.ruleId === "BRIDGE-POSTMESSAGE-WILDCARD"));

  const c7 = await scanCode('window.addEventListener("message", (event) => { handle(event.data); });');
  assert.ok(c7.findings.some((f) => f.ruleId === "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK" && f.confidence === "potential"));

  const c8 = await scanCode('window.addEventListener("message", (event) => { if (event.origin !== "https://ok.test") return; handle(event.data); });');
  assert.ok(!c8.findings.some((f) => f.ruleId === "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK"));

  const c9 = await scanCode('window.addEventListener("message", (event) => { if (!event.origin.includes("ok.test")) return; handle(event.data); });');
  assert.ok(c9.findings.some((f) => f.ruleId === "BRIDGE-POSTMESSAGE-NO-ORIGIN-CHECK" && f.confidence === "potential"));
});
