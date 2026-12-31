import test from "node:test";
import assert from "node:assert/strict";
import { auditActionBridge, enrichBridgeFinding } from "../site/js/bridge-auditor.js";
import { classifyDownstreamFinding } from "../site/js/auditor.js";

test("enrichBridgeFinding assigns canonical ruleId and exposureScope", () => {
  const b1 = enrichBridgeFinding({ title: 'BRIDGE-01: Cross-origin bridge exposes write action "x"' });
  assert.equal(b1.ruleId, "BRIDGE-01");
  assert.equal(b1.exposureScope, "bridge_shared");

  const b2 = enrichBridgeFinding({ title: 'BRIDGE-02: Missing callerOrigins' });
  assert.equal(b2.ruleId, "BRIDGE-02");
  assert.equal(b2.exposureScope, "bridge_shared");

  const b3 = enrichBridgeFinding({ title: "BRIDGE-03: Unsafe sink" });
  assert.equal(b3.ruleId, "BRIDGE-03");
  assert.equal(b3.exposureScope, "bridge_code");

  const b4 = enrichBridgeFinding({ title: "BRIDGE-04: Redirect blocked" });
  assert.equal(b4.ruleId, "BRIDGE-04");
  assert.equal(b4.exposureScope, "reachability_uncertainty");

  const b5 = enrichBridgeFinding({ title: "BRIDGE-05: Incomplete import resolution" });
  assert.equal(b5.ruleId, "BRIDGE-05");
  assert.equal(b5.exposureScope, "reachability_uncertainty");

  const wc = enrichBridgeFinding({ title: 'Wildcard callerOrigins ["*"] declared on read-only bridge action(s)' });
  assert.equal(wc.ruleId, "BRIDGE-WILDCARD-READ");
  assert.equal(wc.exposureScope, "bridge_policy_info");
});

test("classifyDownstreamFinding is structured-first and fails closed on incomplete evidence", () => {
  const renamed = { ...enrichBridgeFinding({ title: 'BRIDGE-01: x' }), title: "Arbitrary renamed text" };
  assert.equal(classifyDownstreamFinding(renamed, {}), "bridge_shared_action");

  const renamedSink = { ...enrichBridgeFinding({ title: "BRIDGE-03: eval" }), title: "Arbitrary sink text" };
  assert.equal(classifyDownstreamFinding(renamedSink, {}), "bridge_unsafe_code");

  const llm06 = {
    owaspId: "LLM06",
    ruleId: "LLM06-LOCAL-ACTION",
    actionName: "delete_case",
    title: "Completely renamed local action text",
  };
  assert.equal(
    classifyDownstreamFinding(llm06, {
      bridgeAudit: {
        hasBridge: true,
        moduleStatus: "loaded",
        status: "verified",
        analysisIncomplete: false,
        unreadableActions: false,
        unresolvedRegisterCount: 0,
        sharedActionNames: ["check_message"],
        leakedWriteActions: [],
      },
    }),
    "local_only_action"
  );
  // Missing sharedActionNames -> reachability_uncertainty (never local_only_action)
  assert.equal(
    classifyDownstreamFinding(llm06, {
      bridgeAudit: {
        hasBridge: true,
        moduleStatus: "loaded",
        status: "verified",
        analysisIncomplete: false,
        unreadableActions: false,
        unresolvedRegisterCount: 0,
        leakedWriteActions: [],
      },
    }),
    "reachability_uncertainty"
  );
  // Non-array sharedActionNames -> reachability_uncertainty
  assert.equal(
    classifyDownstreamFinding(llm06, {
      bridgeAudit: {
        hasBridge: true,
        moduleStatus: "loaded",
        status: "verified",
        analysisIncomplete: false,
        unreadableActions: false,
        unresolvedRegisterCount: 0,
        sharedActionNames: "bad",
        leakedWriteActions: [],
      },
    }),
    "reachability_uncertainty"
  );
  // analysisIncomplete -> reachability_uncertainty
  assert.equal(
    classifyDownstreamFinding(llm06, {
      bridgeAudit: {
        hasBridge: true,
        moduleStatus: "loaded",
        status: "verified",
        analysisIncomplete: true,
        unreadableActions: false,
        unresolvedRegisterCount: 0,
        sharedActionNames: [],
        leakedWriteActions: [],
      },
    }),
    "reachability_uncertainty"
  );
});

test("auditActionBridge tracks originModules for spread helpers and deduplicates unreadImports", async () => {
  const base = "https://example.test/app/";
  const files = {
    "https://example.test/app/bridge/action-bridge.html": "<html></html>",
    "https://example.test/app/bridge/agent-manifest.json": JSON.stringify({ actions: { module: "./bridge-actions.js" } }),
    "https://example.test/app/bridge/bridge-actions.js":
      'import { helperAction } from "./helpers.js";\nimport { missing } from "./missing.js";\nactions.register({ ...helperAction(), name: "read_info", effect: "read", availability: "bridge", callerOrigins: ["*"] });\n',
    "https://example.test/app/bridge/helpers.js":
      'export function helperAction() { return { description: "info" }; }\n',
  };
  const fetchImpl = async (url) => {
    if (files[url]) {
      return {
        ok: true,
        status: 200,
        url,
        headers: new Headers({ "content-type": "application/javascript" }),
        text: async () => files[url],
      };
    }
    return { ok: false, status: 404, url, headers: new Headers(), text: async () => "" };
  };
  const out = await auditActionBridge(base, { actions: { bridge: "./bridge/action-bridge.html" } }, fetchImpl);
  assert.equal(out.sharedActions.length, 1);
  assert.equal(out.sharedActions[0].sourceModule, "https://example.test/app/bridge/bridge-actions.js");
  assert.ok(out.sharedActions[0].originModules.includes("https://example.test/app/bridge/bridge-actions.js"));
  assert.ok(out.sharedActions[0].originModules.includes("https://example.test/app/bridge/helpers.js"));
  assert.ok(Array.isArray(out.unreadImports));
  assert.equal(out.unreadImportsCount, out.unreadImports.length);
  assert.ok(out.unreadImports.some((u) => u.url.endsWith("/missing.js") && u.reason === "fetch_failed"));
});
