import test from "node:test";
import assert from "node:assert/strict";
import { auditAgenticSite } from "../../site/js/auditor.js";
import { auditFixture, makeManifest, makeNetwork } from "./fixtures.mjs";

const ORIGIN = "https://manifest-corpus.example/";
const GOOD_MCP = { protocol: "nsdeploy-agent-mcp/v1", network: "fixture" };
const GOOD_LINKS = { version: 1, networks: { fixture: {} } };

function response(status, body, headers = { "access-control-allow-origin": "*" }) {
  return new Response(body, { status, headers });
}

async function auditRaw({ manifest = makeManifest(), network = makeNetwork(), links = GOOD_LINKS, mcp = GOOD_MCP, bridgeManifest = { actions: { module: "./bridge-actions.js" } }, routes = {} } = {}) {
  const artifacts = {
    "/agent-manifest.json": JSON.stringify(manifest),
    "/links.json": JSON.stringify(links),
    "/agent-mcp.json": JSON.stringify(mcp),
    "/network.json": JSON.stringify(network),
    "/bridge/action-bridge.html": "<!doctype html><html></html>",
    "/bridge/agent-manifest.json": JSON.stringify(bridgeManifest),
    "/bridge/bridge-actions.js": "class BridgeActions { static registerActions() {} }",
  };
  const fetch = async (input) => {
    const url = new URL(input);
    const override = routes[url.pathname];
    if (override) return response(override.status ?? 200, override.body ?? "", override.headers);
    return artifacts[url.pathname] === undefined ? response(404, "missing") : response(200, artifacts[url.pathname]);
  };
  return auditAgenticSite(ORIGIN, { fetch });
}

test("primary manifest availability and JSON decoding have stable failure classifications", async (t) => {
  for (const status of [404, 410, 429, 500, 503]) {
    await t.test(`agent-manifest.json HTTP ${status}`, async () => {
      const result = await auditRaw({ routes: { "/agent-manifest.json": { status, body: "unavailable" } } });
      assert.equal(result.reachable, false);
      assert.equal(result.conformancePassed, false);
      assert.match(result.findings[0].title, /Missing or unreadable agent-manifest\.json/);
    });
  }
  for (const [label, body, validJson] of [
    ["empty", "", false], ["truncated object", "{", false], ["trailing comma", '{"brand":"x",}', false],
    ["plain text", "not json", false], ["HTML error page", "<!doctype html><title>error</title>", false],
    ["array root", "[]", true], ["number root", "17", true], ["boolean root", "true", true],
  ]) {
    await t.test(`agent-manifest.json ${label}`, async () => {
      const result = await auditRaw({ routes: { "/agent-manifest.json": { body } } });
      assert.equal(result.reachable, validJson);
      assert.equal(result.conformancePassed, false);
      if (validJson) assert.ok(result.findings.some((finding) => /No networks declared/.test(finding.title)));
    });
  }
  await t.test("null manifest root is currently an unhandled scanner edge", { todo: "[TODO:manifest-null-root] Null JSON root reaches manifest.brand access and throws instead of returning an invalid manifest finding." }, async () => {
    await assert.doesNotReject(() => auditRaw({ routes: { "/agent-manifest.json": { body: "null" } } }));
  });
});

test("manifest networks declaration types are rejected as missing conformance", async (t) => {
  const values = [undefined, null, false, 0, "fixture", {}, { name: "fixture" }, []];
  for (const [index, networks] of values.entries()) {
    await t.test(`networks value variant ${index + 1}`, async () => {
      const manifest = makeManifest();
      if (networks === undefined) delete manifest.networks;
      else manifest.networks = networks;
      const result = await auditRaw({ manifest });
      assert.equal(result.conformancePassed, false);
      assert.ok(result.findings.some((finding) => /No networks declared/.test(finding.title)));
    });
  }
  for (const networks of [[{}], [{ name: "fixture" }], [{ front_man: "front_agent" }], [{ name: "fixture", front_man: "front_agent", hocon: "missing.json" }]]) {
    await t.test(`network entry shape ${JSON.stringify(networks)}`, async () => {
      const result = await auditRaw({ manifest: { ...makeManifest(), networks } });
      assert.equal(result.reachable, true);
      assert.equal(result.conformancePassed, false);
    });
  }
});

test("front_man matching is exact across missing, mismatched, and duplicate tool names", async (t) => {
  const cases = [
    { label: "missing tools", network: {} },
    { label: "empty tools", network: { tools: [] } },
    { label: "wrong tool name", network: { tools: [{ name: "other", instructions: "Read public facts." }] } },
    { label: "front name has different case", network: { tools: [{ name: "FRONT_AGENT", instructions: "Read public facts." }] } },
    { label: "unnamed tool", network: { tools: [{ instructions: "Read public facts." }] } },
    { label: "duplicate matching names", network: { tools: [{ name: "front_agent" }, { name: "front_agent" }] }, valid: true },
    { label: "matching non-front tool", network: { tools: [{ name: "helper" }, { name: "front_agent" }] }, valid: true },
  ];
  for (const item of cases) {
    await t.test(item.label, async () => {
      const result = await auditRaw({ network: item.network });
      assert.equal(result.findings.some((finding) => /Front agent "front_agent" verified/.test(finding.title)), Boolean(item.valid));
      if (!item.valid) assert.ok(result.findings.some((finding) => /Invalid front_man/.test(finding.title)));
    });
  }
  const names = ["front_agent ", " front_agent", "front-agent", "front_agent_v2", "front_agent\n"];
  for (const toolName of names) {
    await t.test(`no fuzzy name match for ${JSON.stringify(toolName)}`, async () => {
      const result = await auditRaw({ network: { tools: [{ name: toolName, instructions: "Public help." }] } });
      assert.ok(result.findings.some((finding) => /Invalid front_man/.test(finding.title)));
    });
  }
  await t.test("null network declaration is handled as invalid input", { todo: "[TODO:manifest-null-network] A null item inside manifest.networks currently throws while reading netEntry.name instead of returning a conformance finding." }, async () => {
    await assert.doesNotReject(() => auditRaw({ manifest: { ...makeManifest(), networks: [null] } }));
  });
});

test("agent-mcp.json requires both non-empty descriptor fields", async (t) => {
  const invalid = [
    ["null", null], ["empty object", {}], ["protocol missing", { network: "fixture" }],
    ["network missing", { protocol: "nsdeploy-agent-mcp/v1" }], ["empty protocol", { protocol: "", network: "fixture" }],
    ["empty network", { protocol: "nsdeploy-agent-mcp/v1", network: "" }],
    ["numeric protocol", { protocol: 4, network: "fixture" }], ["array network", { protocol: "v1", network: [] }],
  ];
  for (const [label, mcp] of invalid) {
    const wrongTruthyType = label === "numeric protocol" || label === "array network";
    const todoId = label === "numeric protocol" ? "TODO:mcp-protocol-type" : "TODO:mcp-network-type";
    await t.test(label, wrongTruthyType ? { todo: `[${todoId}] Descriptor validation currently accepts truthy non-string protocol/network values.` } : {}, async () => {
      const result = await auditRaw({ mcp });
      assert.equal(result.conformancePassed, false);
      assert.ok(result.findings.some((finding) => /Missing or invalid agent-mcp\.json/.test(finding.title)));
    });
  }
  for (const [label, body] of [["empty", ""], ["truncated", "{"], ["wrong JSON", "[]"], ["HTML", "<html>bad</html>"]]) {
    await t.test(`malformed agent-mcp.json: ${label}`, async () => {
      const result = await auditRaw({ routes: { "/agent-mcp.json": { body } } });
      assert.equal(result.conformancePassed, false);
      assert.ok(result.findings.some((finding) => /Missing or invalid agent-mcp\.json/.test(finding.title)));
    });
  }
});

test("public_mcp_facade only makes a missing 404 optional when explicitly false", async (t) => {
  for (const value of [false, true, undefined, null, 0, "false"]) {
    for (const status of [404, 500]) {
      await t.test(`public_mcp_facade=${String(value)} with HTTP ${status}`, async () => {
        const manifest = makeManifest({ deployment: value === undefined ? {} : { public_mcp_facade: value } });
        const result = await auditRaw({ manifest, routes: { "/agent-mcp.json": { status, body: "missing" } } });
        const optional = result.findings.some((finding) => /Optional agent-mcp\.json/.test(finding.title));
        assert.equal(optional, value === false && status === 404);
        assert.equal(result.conformancePassed, value === false && status === 404);
      });
    }
  }
});

test("links.json must be version 1 with a networks object", async (t) => {
  const invalid = [
    ["null", null], ["array", []], ["wrong version", { version: 2, networks: {} }],
    ["version as string", { version: "1", networks: {} }], ["missing networks", { version: 1 }],
    ["networks array", { version: 1, networks: [] }], ["networks string", { version: 1, networks: "fixture" }],
    ["networks null", { version: 1, networks: null }], ["networks boolean", { version: 1, networks: false }],
  ];
  for (const [label, links] of invalid) {
    const objectTypeGap = label === "networks array" || label === "networks null";
    const todoId = label === "networks array" ? "TODO:links-networks-array" : "TODO:links-networks-null";
    await t.test(label, objectTypeGap ? { todo: `[${todoId}] links.json currently treats null/array networks as an object and passes conformance.` } : {}, async () => {
      const result = await auditRaw({ links });
      assert.equal(result.conformancePassed, false);
      assert.ok(result.findings.some((finding) => /Missing or invalid links\.json/.test(finding.title)));
    });
  }
  for (const [label, body] of [["empty", ""], ["malformed", "{"], ["plain text", "not JSON"], ["HTML", "<html></html>"]]) {
    await t.test(`invalid links.json response ${label}`, async () => {
      const result = await auditRaw({ routes: { "/links.json": { body } } });
      assert.equal(result.conformancePassed, false);
      assert.ok(result.findings.some((finding) => /Missing or invalid links\.json/.test(finding.title)));
    });
  }
});

test("allowed peer entries preserve strict HTTPS-only allowlist calibration", async (t) => {
  const entries = [
    ["one HTTPS origin", ["https://peer.example"] , "medium"],
    ["HTTPS port", ["https://peer.example:8443"] , "medium"],
    ["HTTPS path", ["https://peer.example/agents"] , "medium"],
    ["HTTP origin", ["http://peer.example"] , "critical"],
    ["localhost HTTP", ["http://localhost:8081"] , "critical"],
    ["IPv4 HTTP", ["http://127.0.0.1:3000"] , "critical"],
    ["wildcard", ["*"] , "critical"],
    ["scheme wildcard", ["https://*"] , "critical"],
    ["empty list", [] , "critical"],
    ["mixed HTTPS and HTTP", ["https://peer.example", "http://other.example"] , "critical"],
    ["object entry", [{ origin: "https://peer.example" }] , "critical"],
    ["empty string entry", [""] , "critical"],
  ];
  for (const [label, allowedPeers, severity] of entries) {
    await t.test(label, async () => {
      const result = await auditRaw({ manifest: makeManifest({ mode: "allowlist", allowedPeers }) });
      assert.ok(result.findings.some((finding) => finding.owaspId === "LLM03" && finding.severity === severity));
      assert.equal(result.findings.some((finding) => /Wildcard origin/.test(finding.title)), allowedPeers.some((peer) => typeof peer === "string" && peer.includes("*")));
    });
  }
});

test("HTTPS allowlist URL forms remain explicit origins while every malformed scheme fails closed", async (t) => {
  const valid = [
    "https://one.example", "https://two.example:443", "https://three.example:8443", "https://four.example/path",
    "https://five.example/a/b", "https://six.example?view=public", "https://seven.example#section",
    "https://eight.example.", "https://xn--bcher-kva.example", "https://[2001:db8::1]", "https://peer.invalid", "https://sub.peer.invalid:9443/agent",
  ];
  for (const origin of valid) {
    await t.test(`explicit HTTPS peer ${origin}`, async () => {
      const result = await auditRaw({ manifest: makeManifest({ mode: "allowlist", allowedPeers: [origin] }) });
      assert.ok(result.findings.some((finding) => finding.title.includes("Explicit HTTPS peer allowlist") && finding.severity === "medium"));
    });
  }
  const invalid = ["http://peer.example", "ftp://peer.example", "//peer.example", "peer.example", "https://", "https://*.example", "*", "", null, 9, {}, []];
  for (const [index, origin] of invalid.entries()) {
    await t.test(`non-HTTPS/malformed peer ${index + 1}`, async () => {
      const result = await auditRaw({ manifest: makeManifest({ mode: "allowlist", allowedPeers: [origin] }) });
      assert.ok(result.findings.some((finding) => finding.owaspId === "LLM03" && finding.severity === "critical"));
    });
  }
});

test("RFC 2606 placeholder peer references stay visible as declared links without network access", async (t) => {
  const refs = [
    "https://peer.invalid/network.json", "https://one.peer.invalid/network.json", "https://two.peer.invalid:8443/agents/net.json",
    "https://three.invalid", "http://four.invalid/network.json", "https://five.example.invalid/network.json",
    "https://six.invalid/agent.network.json", "https://seven.invalid:9443/net", "https://eight.invalid/",
    "https://nine.invalid/network.json?fixture=1", "https://ten.invalid/network.json#fixture", "https://eleven.invalid/a/b/network.json",
  ];
  for (const [index, ref] of refs.entries()) {
    await t.test(`reserved placeholder link ${index + 1}`, async () => {
      const links = { version: 1, networks: { fixture: { [`peer_${index}`]: ref } } };
      const result = await auditRaw({ links });
      assert.equal(result.conformancePassed, true);
      assert.equal(result.discoveredPeers.length, 1);
      assert.equal(result.discoveredPeers[0].ref, ref);
    });
  }
});

test("network agent cap is bounded at the declared maximum", async (t) => {
  for (const count of [1, 2, 10, 50, 99, 100, 101, 125]) {
    await t.test(`${count} agent definitions`, async () => {
      const tools = Array.from({ length: count }, (_, index) => ({ name: index === 0 ? "front_agent" : `agent_${index}`, instructions: "Answer public questions." }));
      const result = await auditRaw({ network: { tools, commondefs: { replacement_strings: {} } } });
      assert.equal(result.findings.some((finding) => /Excessive agent count/.test(finding.title)), count > 100);
      assert.ok(result.graph.nodes.length <= 100);
    });
  }
});

test("bridge manifest module references are validated without losing bridge reachability", async (t) => {
  const values = [
    ["relative module", { actions: { module: "./bridge-actions.js" } }, true],
    ["nested module", { actions: { module: "./src/actions.js" } }, true],
    ["absolute URL module", { actions: { module: "https://cdn.example/actions.js" } }, true],
    ["missing actions", {}, false], ["missing module", { actions: {} }, false],
    ["empty module", { actions: { module: "" } }, false], ["non-string module", { actions: { module: 3 } }, true],
    ["actions array", { actions: [] }, false], ["null manifest", null, false],
  ];
  for (const [label, bridgeManifest, valid] of values) {
    const wrongModuleType = label === "non-string module";
    await t.test(label, wrongModuleType ? { todo: "[TODO:bridge-module-type] Bridge manifest validation currently accepts any truthy module value, including a number." } : {}, async () => {
      const manifest = makeManifest({ actions: { bridge: "bridge/action-bridge.html" } });
      const result = await auditRaw({ manifest, bridgeManifest });
      assert.equal(result.bridgeAudit.bridgeManifestValid, valid);
      assert.equal(result.bridgeAudit.bridgeReachable, true);
    });
  }
});

