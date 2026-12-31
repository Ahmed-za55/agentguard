import test from "node:test";
import assert from "node:assert/strict";
import { extractLocalActionMetadata, auditActionBridge } from "../site/js/bridge-auditor.js";
import { auditAgenticSite } from "../site/js/auditor.js";

test("extractLocalActionMetadata captures effect, availability, confirm cue, and expectedVersion guard", () => {
  const src = `
    actions.register({
      name: "delete_case",
      effect: "irreversible",
      availability: "local",
      description: "Delete one saved case. The browser asks the visitor to confirm.",
      parameters: { id: "string", expectedVersion: "number" },
    });
  `;
  const meta = extractLocalActionMetadata(src);
  assert.deepEqual(meta.delete_case, {
    effect: "irreversible",
    availability: "local",
    hasConfirmCue: true,
    hasVersionGuard: true,
  });
});

test("auditAgenticSite downgrades verified local confirmed delete_case to info while flagging unverified delete_account high", async () => {
  const base = "https://example.test/app/";
  const manifest = {
    name: "Test Agent",
    actions: { agentTools: ["delete_case", "delete_account"] },
    primary_network: { name: "net", front_man: "agent", agents: [{ name: "agent", instructions: "Help users safely." }] },
  };
  const fetchImpl = async (url) => {
    if (String(url).endsWith("agent-manifest.json")) {
      return {
        ok: true,
        status: 200,
        url: String(url),
        headers: new Headers({ "content-type": "application/json", "access-control-allow-origin": "*" }),
        text: async () => JSON.stringify(manifest),
      };
    }
    return { ok: false, status: 404, url: String(url), headers: new Headers(), text: async () => "" };
  };
  const res = await auditAgenticSite(base, {
    fetch: fetchImpl,
    localActionMetadata: {
      delete_case: { effect: "irreversible", availability: "local", hasConfirmCue: true, hasVersionGuard: true },
    },
  });
  const deleteCaseFinding = res.findings.find((f) => f.title.includes('"delete_case"'));
  const deleteAccountFinding = res.findings.find((f) => f.title.includes('"delete_account"'));
  assert.equal(deleteCaseFinding.severity, "info");
  assert.equal(deleteAccountFinding.severity, "high");
});

test("bridge-exposed irreversible delete_case still triggers critical BRIDGE-01 despite confirmation", async () => {
  const base = "https://example.test/b/";
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u.endsWith("bridge/index.html")) return { ok: true, status: 200, url: u, headers: new Headers(), text: async () => "<html></html>" };
    if (u.endsWith("bridge/agent-manifest.json")) return { ok: true, status: 200, url: u, headers: new Headers(), text: async () => JSON.stringify({ actions: { module: "./m.js" } }) };
    if (u.endsWith("bridge/m.js")) return {
      ok: true, status: 200, url: u, headers: new Headers(),
      text: async () => 'actions.register({ name: "delete_case", effect: "irreversible", availability: "bridge", confirmsInWindow: true, callerOrigins: ["https://partner.example"] });',
    };
    return { ok: false, status: 404, url: u, headers: new Headers(), text: async () => "" };
  };
  const res = await auditActionBridge(base, { actions: { bridge: "./bridge/index.html" } }, fetchImpl);
  assert.equal(res.writeLeakDetected, true);
  assert.ok(res.findings.some((f) => f.severity === "critical" && f.title.startsWith("BRIDGE-01:")));
});
