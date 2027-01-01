import test from "node:test";
import assert from "node:assert/strict";
import { buildSupplyChainAttackChains } from "../site/js/attack-graph.js";
import { analyzeInformationFlow } from "../site/js/taint-analyzer.js";

const STAGES = [
  "untrusted_source",
  "agent",
  "tool",
  "sensitive_permission",
  "potential_impact",
];

function analyzeChain(edgeType, sanitized = false) {
  const edges = [
    ["untrusted-peer", "coordinator"],
    ["coordinator", "records-tool"],
    ["records-tool", "private-permission"],
    ["private-permission", "exfiltration-tool"],
  ].map(([from, to]) => ({
    from,
    to,
    edgeType,
    ...(sanitized ? { sanitized: true } : {}),
  }));
  return analyzeInformationFlow({
    url: "https://agent.example/",
    graph: { edges },
    findings: [
      { owasp: "LLM01", title: "Untrusted peer prompt injection", agent: "untrusted-peer" },
      { owasp: "LLM02", title: "Private credential access", agent: "private-permission" },
      { owasp: "LLM06", title: "Outbound exfiltration sink", agent: "exfiltration-tool" },
    ],
  });
}

test("builds an evidence-backed five-stage peer-to-exfiltration chain", () => {
  const report = analyzeChain("flow");
  const [chain] = buildSupplyChainAttackChains(report);

  assert.ok(chain);
  assert.deepEqual(chain.hops.map((hop) => hop.stage), STAGES);
  assert.deepEqual(chain.hops.map((hop) => hop.nodeId), [
    "untrusted-peer",
    "coordinator",
    "records-tool",
    "private-permission",
    "exfiltration-tool",
  ]);
  assert.ok(chain.hops.every((hop) => hop.evidence.length > 0));
  assert.ok(chain.hops.every((hop) => Array.isArray(hop.edgeTypes)));
  assert.equal(chain.blockingControl, "inspectOutgoingRequest");
  assert.equal(chain.confidence, "potential_exposure");
  assert.equal(chain.mitigated, false);
});

test("returns sanitized-only flow as mitigated, not active", () => {
  const [chain] = buildSupplyChainAttackChains(analyzeChain("flow", true));

  assert.ok(chain);
  assert.equal(chain.mitigated, true);
  assert.equal(chain.confidence, "potential_exposure");
  assert.equal(buildSupplyChainAttackChains(analyzeChain("flow", true)).filter((item) => !item.mitigated).length, 0);
});

test("proves flow only when runtime-confirmed evidence is explicit", () => {
  const report = analyzeChain("flow");
  report.toxicPaths[0].flowStatus = "confirmed";
  report.toxicPaths[0].runtimeConfirmation = "observed";

  const [chain] = buildSupplyChainAttackChains(report);
  assert.equal(chain.confidence, "proven_flow");
});

test("supply-chain and dependency edges remain potential exposure, never proven flow", () => {
  for (const edgeType of ["supply_chain", "dependency"]) {
    const [chain] = buildSupplyChainAttackChains(analyzeChain(edgeType));
    assert.ok(chain, `${edgeType} graph should retain its analyzer toxic path`);
    assert.equal(chain.confidence, "potential_exposure");
    assert.equal(chain.mitigated, false);
    assert.ok(chain.hops.some((hop) => hop.edgeTypes.includes(edgeType)));
  }
});

test("empty and malformed reports safely produce no chains", () => {
  for (const report of [
    null,
    undefined,
    {},
    { toxicPaths: "invalid" },
    { toxicPaths: [null, {}, { path: ["a", "b"] }, { path: ["a", 3] }] },
  ]) {
    assert.deepEqual(buildSupplyChainAttackChains(report), []);
  }
});
