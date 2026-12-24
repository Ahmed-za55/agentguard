import test from "node:test";
import assert from "node:assert/strict";
import { validateTargetUrl } from "../../site/js/security-utils.js";
import { auditFixture, createFetchFixture, makeManifest, makeNetwork } from "./fixtures.mjs";

const knownModes = ["closed", "open", "allowlist", "consent"];
const unknownModes = ["consent-gated", "ask", "prompt", "allow-with-consent", "consent-required", "open-read-only", "custom-foo", "", "consent-gated ", "CLOSED"];

test("canonical peer modes stay canonical and noncanonical strings are explicitly counted", async (t) => {
  for (const mode of knownModes) {
    await t.test(`canonical mode ${JSON.stringify(mode)}`, async () => {
      const result = await auditFixture({ manifest: makeManifest({ mode, allowedPeers: mode === "allowlist" ? ["https://example.com"] : [] }) });
      assert.equal(result.findings.some((finding) => finding.owaspId === "LLM03-unknown"), false);
      assert.equal(result.summary.unknown_mode, 0);
    });
  }
  for (const mode of unknownModes) {
    await t.test(`unknown mode ${JSON.stringify(mode)}`, async () => {
      const result = await auditFixture({ manifest: makeManifest({ mode }) });
      const finding = result.findings.find((item) => item.owaspId === "LLM03-unknown");
      assert.equal(finding?.severity, "critical");
      assert.ok(finding.evidence.includes(JSON.stringify(mode)));
      assert.equal(result.summary.unknown_mode, 1);
      assert.equal(result.summary.schema_version, "1.1.1");
    });
  }
  await t.test("missing peer_policy.mode is counted as an unknown mode", async () => {
    const manifest = makeManifest();
    delete manifest.peer_policy.mode;
    const result = await auditFixture({ manifest });
    const finding = result.findings.find((item) => item.owaspId === "LLM03-unknown");
    assert.equal(finding?.severity, "critical");
    assert.match(finding?.evidence || "", /undefined/);
    assert.equal(result.summary.unknown_mode, 1);
  });
});

test("explicit HTTPS allowlists pass calibration while unsafe origins fail closed", async (t) => {
  const explicitHttps = [
    "https://example.com", "https://api.example.com", "https://example.com:8443", "https://sub.domain.example",
    "https://example.net", "https://example.org", "https://192.0.2.10", "https://[2001:db8::1]",
    "https://example.com.evil.tld", "https://xn--bcher-kva.example",
  ];
  for (const origin of explicitHttps) {
    await t.test(`explicit HTTPS origin ${origin}`, async () => {
      const result = await auditFixture({ manifest: makeManifest({ mode: "allowlist", allowedPeers: [origin] }) });
      assert.ok(result.findings.some((finding) => finding.title.includes("Explicit HTTPS peer allowlist") && finding.severity === "medium"));
      assert.equal(result.findings.some((finding) => finding.title === "Open, missing, or unsafe peer policy"), false);
    });
  }
  const unsafe = ["http://localhost:8081", "http://127.0.0.1:3000", "*", "https://*.example.com", "", "not a URL"];
  for (const origin of unsafe) {
    await t.test(`unsafe allowlist entry ${JSON.stringify(origin)}`, async () => {
      const result = await auditFixture({ manifest: makeManifest({ mode: "allowlist", allowedPeers: [origin] }) });
      assert.ok(result.findings.some((finding) => finding.owaspId === "LLM03" && finding.severity === "critical"));
    });
  }
});

test("a lookalike suffix host is not covered by a different HTTPS allowlist origin", async () => {
  const manifest = makeManifest({ mode: "closed", allowedPeers: ["https://example.com"] });
  const network = makeNetwork({ tools: ["https://example.com.evil.tld/network.json"] });
  const result = await auditFixture({ manifest, network });
  assert.ok(result.findings.some((finding) => /Undeclared outbound peer URL/.test(finding.title)));
});

test("allowed peer matching uses normalized origins, not URL path or query text", async (t) => {
  const peerReferences = [
    "https://EXAMPLE.com/", "https://example.com:443/network.json", "https://example.com/a/../network.json",
    "https://example.com/network.json?source=discovery", "https://example.com/network.json#manifest",
    "https://example.com/%2e%2e/network.json", "https://example.com:443/a/b/c", "https://example.com/?next=/outside",
    "https://example.com/network.json?host=example.com.evil.tld", "https://example.com/agent%2Fnetwork.json",
  ];
  for (const peer of peerReferences) {
    await t.test(peer, async () => {
      const manifest = makeManifest({ mode: "closed", allowedPeers: ["https://example.com"] });
      const result = await auditFixture({ manifest, network: makeNetwork({ tools: [peer] }) });
      assert.equal(result.findings.some((finding) => /Undeclared outbound peer URL/.test(finding.title)), false);
    });
  }
});

test("wildcard caller origins distinguish read-only and write-capable bridge actions", async (t) => {
  const readActions = [
    "get_public_status", "list_public_items", "read_public_catalog", "fetch_public_news", "search_public_help",
    "lookup_public_hours", "find_public_location", "describe_public_menu", "check_public_version", "view_public_page",
  ];
  const writeActions = [
    "submit_local_dsar", "reserve_stock", "send_to_cart", "issue_deletion_receipt", "claim_lost_item",
    "remove_from_list", "delete_account", "transfer_funds", "pay_invoice", "file_local_claim",
  ];
  const auditBridgeAction = async (name, effect) => {
    const bridgeSource = `actions.register({ name: "${name}", effect: "${effect}", availability: "bridge", callerOrigins: ["*"], execute: async () => null });`;
    const manifest = makeManifest({ actions: { bridge: "bridge/action-bridge.html", agentTools: [] } });
    const fetch = createFetchFixture({ "https://corpus.example": { manifest, network: makeNetwork(), bridgeSource } });
    const { auditAgenticSite } = await import("../../site/js/auditor.js");
    return auditAgenticSite("https://corpus.example/", { fetch });
  };
  for (const name of readActions) {
    await t.test(`wildcard origin read action ${name}`, async () => {
      const result = await auditBridgeAction(name, "read");
      assert.equal(result.bridgeAudit.writeLeakDetected, false);
      assert.equal(result.bridgeAudit.findings.some((finding) => finding.title.includes("BRIDGE-02")), false);
    });
  }
  for (const name of writeActions) {
    await t.test(`wildcard origin write action ${name}`, async () => {
      const result = await auditBridgeAction(name, "write");
      assert.equal(result.bridgeAudit.writeLeakDetected, true);
      assert.ok(result.bridgeAudit.findings.some((finding) => finding.title.includes("BRIDGE-02") && finding.severity === "high"));
    });
  }
});

test("HTTP diagnostics distinguish 429, 404, 500, and malformed JSON", async (t) => {
  for (const artifact of ["links.json", "agent-mcp.json", "bridge/action-bridge.html", "bridge/agent-manifest.json"]) {
    for (const status of [429, 404, 500]) {
      await t.test(`${artifact} HTTP ${status}`, async () => {
        const manifest = makeManifest({ actions: { bridge: "bridge/action-bridge.html", agentTools: [] } });
        const fetch = createFetchFixture({ "https://corpus.example": { manifest, network: makeNetwork() } }, { overrides: { [artifact]: status } });
        const { auditAgenticSite } = await import("../../site/js/auditor.js");
        const result = await auditAgenticSite("https://corpus.example/", { fetch });
        const text = result.findings.map((finding) => `${finding.title} ${finding.evidence}`).join("\n");
        if (status === 429) assert.match(text, /HTTP 429.*rate limit|HTTP 429/i);
        else assert.match(text, new RegExp(`HTTP ${status}|${artifact.replace(/[.*+?^${}()|[\\]\\]/g, "\\$&")}`, "i"));
      });
    }
  }
  for (const artifact of ["links.json", "agent-mcp.json", "bridge/agent-manifest.json"]) {
    await t.test(`${artifact} invalid JSON`, async () => {
      const manifest = makeManifest({ actions: artifact.startsWith("bridge/") ? { bridge: "bridge/action-bridge.html", agentTools: [] } : {} });
      const fetch = createFetchFixture({ "https://corpus.example": { manifest, network: makeNetwork() } }, { overrides: { [artifact]: { status: 200, body: "{invalid" } } });
      const { auditAgenticSite } = await import("../../site/js/auditor.js");
      const result = await auditAgenticSite("https://corpus.example/", { fetch });
      assert.ok(result.findings.some((finding) => /invalid|Missing or invalid/i.test(finding.title)));
    });
  }
});

test("opaque browser bridge failures are labeled differently from CLI network failures", async (t) => {
  const previousWindow = globalThis.window;
  globalThis.window = { location: { href: "https://corpus.example/", origin: "https://corpus.example" } };
  try {
    const manifest = makeManifest({ actions: { bridge: "bridge/action-bridge.html", agentTools: [] } });
    const browserFetch = createFetchFixture({ "https://corpus.example": { manifest, network: makeNetwork() } }, {
      throwFor: new Map([["/bridge/action-bridge.html", new TypeError("Failed to fetch")]]),
    });
    const { auditAgenticSite } = await import("../../site/js/auditor.js");
    const browser = await auditAgenticSite("https://corpus.example/", { fetch: browserFetch });
    assert.ok(browser.findings.some((finding) => /uninspectable in browser due to CORS\/network policy/i.test(finding.title)));
  } finally {
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  }
  await t.test("Node-style failure keeps the explicit bridge load error", async () => {
    const manifest = makeManifest({ actions: { bridge: "bridge/action-bridge.html", agentTools: [] } });
    const fetch = createFetchFixture({ "https://corpus.example": { manifest, network: makeNetwork() } }, {
      throwFor: new Map([["/bridge/action-bridge.html", new TypeError("fetch failed: name resolution")]]),
    });
    const { auditAgenticSite } = await import("../../site/js/auditor.js");
    const result = await auditAgenticSite("https://corpus.example/", { fetch });
    assert.ok(result.findings.some((finding) => finding.title === "Declared actions.bridge failed to load"));
  });
});

test("target URL parser covers allowed HTTP(S) forms and rejects unsafe schemes", async (t) => {
  const accepted = [
    "https://example.com", "http://localhost:8081", "http://127.0.0.1:3000", "https://example.com.evil.tld",
    "https://fixture.invalid/network.json", "https://192.0.2.1:8443/path", "https://[2001:db8::1]/",
    "https://sub.example.org/a?b=1", "https://xn--bcher-kva.example", "https://example.com.",
  ];
  for (const raw of accepted) {
    await t.test(`accept ${raw}`, () => assert.equal(validateTargetUrl(raw), new URL(raw).href));
  }
  const rejected = ["javascript:alert(1)", "data:text/plain,x", "file:///tmp/x", "blob:https://example.com/id", "vbscript:msgbox(1)", "ftp://example.com"];
  for (const raw of rejected) {
    await t.test(`reject ${raw}`, () => assert.throws(() => validateTargetUrl(raw)));
  }
  for (const [label, raw] of [["empty", ""], ["whitespace", "   "], ["malformed bracket", "https://["], ["missing authority", "https:///"]]) {
    await t.test(`reject invalid ${label}`, () => assert.throws(() => validateTargetUrl(raw)));
  }
});

test("RFC 2606 invalid peers are handled offline as unreachable downstream nodes", async () => {
  const sites = {
    "https://corpus.example": {
      manifest: makeManifest(),
      network: makeNetwork(),
      links: { version: 1, networks: { fixture: { placeholder: "https://reserved.invalid/network.json" } } },
    },
  };
  const fetch = createFetchFixture(sites);
  const { auditSupplyChain } = await import("../../site/js/auditor.js");
  const result = await auditSupplyChain("https://corpus.example/", { maxDepth: 1, fetch });
  assert.equal(result.hops.length, 2);
  assert.equal(result.hops[1].status, "unreachable");
  assert.match(result.hops[1].url, /reserved\.invalid/);
});
