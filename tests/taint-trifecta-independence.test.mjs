import test from "node:test";
import assert from "node:assert/strict";
import { analyzeInformationFlow } from "../site/js/taint-analyzer.js";

test("single exfiltration finding alone does NOT trigger Lethal Trifecta", () => {
  const result = analyzeInformationFlow({
    url: "https://single.example/",
    findings: [
      {
        owasp: "LLM02",
        title: "Outbound exfiltration cue",
        evidence: "Possible exfiltration cue in instructions.",
        agent: "assistant",
      },
    ],
  });
  assert.equal(result.trifectaAxes.privilegedSink, false);
  assert.equal(result.lethalTrifectaDetected, false);
});

test("single node with all three labels and no multi-node path does NOT trigger Lethal Trifecta", () => {
  const result = analyzeInformationFlow({
    url: "https://same-node.example/",
    findings: [
      { owasp: "LLM01", title: "Prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private sly_data access", agent: "assistant" },
      { owasp: "LLM06", title: "Privileged destructive sink", agent: "assistant" },
    ],
  });
  assert.equal(result.lethalTrifectaDetected, false);
});

test("multi-node graph with independent LLM01, LLM02, and LLM06 evidence triggers Potential Lethal Trifecta", () => {
  const result = analyzeInformationFlow({
    url: "https://root.example/",
    graph: {
      edges: [{ from: "assistant", to: "https://peer.example/" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://peer.example/" },
    ],
  });
  assert.equal(result.lethalTrifectaDetected, true);
  assert.ok(result.toxicPaths.length >= 1);
  assert.ok(result.toxicPaths[0].path.length >= 2);
});

test("two PRIVATE_DATA_ACCESS findings without a PRIVILEGED_SINK do NOT trigger Lethal Trifecta", () => {
  const result = analyzeInformationFlow({
    url: "https://no-sink.example/",
    graph: {
      edges: [{ from: "assistant", to: "https://peer.example/" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" },
      { owasp: "LLM02", title: "Private sly_data read", sourceUrl: "https://peer.example/" },
    ],
  });
  assert.equal(result.trifectaAxes.privilegedSink, false);
  assert.equal(result.lethalTrifectaDetected, false);
  assert.equal(result.toxicPaths.length, 0);
});

test("all three axes on disconnected nodes do NOT trigger Lethal Trifecta", () => {
  const result = analyzeInformationFlow({
    url: "https://disconnected.example/",
    graph: {
      edges: [],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "source-agent" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://data.example/" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://sink.example/" },
    ],
  });
  assert.equal(result.lethalTrifectaDetected, false);
  assert.equal(result.toxicPaths.length, 0);
});

test("typedEdges preserves semantic edgeType and marks toxic paths as potential_static", () => {
  const result = analyzeInformationFlow({
    url: "https://typed-root.example/",
    graph: {
      edges: [{ from: "assistant", to: "https://peer.example/", edgeType: "supply_chain" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://peer.example/" },
    ],
  });
  assert.equal(result.lethalTrifectaDetected, true);
  assert.ok(Array.isArray(result.typedEdges));
  assert.ok(result.typedEdges.some((e) => e.from === "assistant" && e.to === "https://peer.example/" && e.edgeType === "supply_chain"));
  assert.equal(result.toxicPaths[0].flowStatus, "potential_static");
  assert.deepEqual(result.toxicPaths[0].edgeTypes, ["supply_chain"]);
  assert.ok(Array.isArray(result.diagnostics));
});

test("diagnostics defaults to empty array on clean inputs without macro errors", () => {
  const result = analyzeInformationFlow(null);
  assert.deepEqual(result.typedEdges, []);
  assert.deepEqual(result.diagnostics, []);
});

test("capability-only edges are classified as potential_capability_path with runtimeConfirmation not_observed", () => {
  const result = analyzeInformationFlow({
    url: "https://cap-only.example/",
    graph: {
      edges: [
        { from: "assistant", to: "private-tool", edgeType: "capability" },
        { from: "private-tool", to: "send-tool", edgeType: "dependency" },
      ],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", agent: "private-tool" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", agent: "send-tool" },
    ],
  });
  assert.equal(result.lethalTrifectaDetected, true);
  assert.equal(result.toxicPaths[0].pathClass, "potential_capability_path");
  assert.equal(result.toxicPaths[0].runtimeConfirmation, "not_observed");
});

test("supply_chain edges are NOT promoted to potential_flow_path without explicit flow edges", () => {
  const result = analyzeInformationFlow({
    url: "https://flow-edge.example/",
    graph: {
      edges: [{ from: "assistant", to: "https://peer.example/", edgeType: "supply_chain" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://peer.example/" },
    ],
  });
  assert.equal(result.toxicPaths[0].pathClass, "potential_capability_path");
  assert.equal(result.toxicPaths[0].edgeTypes[0], "supply_chain");
  assert.equal(result.toxicPaths[0].runtimeConfirmation, "not_observed");
});

test("explicit flow edges classify as potential_flow_path with axisNodes metadata", () => {
  const result = analyzeInformationFlow({
    url: "https://explicit-flow.example/",
    graph: {
      edges: [{ from: "assistant", to: "https://peer.example/", edgeType: "flow" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://peer.example/" },
    ],
  });
  assert.equal(result.toxicPaths[0].pathClass, "potential_flow_path");
  assert.equal(result.toxicPaths[0].edgeTypes[0], "flow");
  assert.ok(result.toxicPaths[0].edgeTypeSets[0].includes("flow"));
  const contributing = new Set([
    ...result.toxicPaths[0].axisNodes.UNTRUSTED_SOURCE,
    ...result.toxicPaths[0].axisNodes.PRIVATE_DATA_ACCESS,
    ...result.toxicPaths[0].axisNodes.PRIVILEGED_SINK,
  ]);
  assert.ok(contributing.size >= 2);
  assert.equal(result.toxicPaths[0].runtimeConfirmation, "not_observed");
});

test("multi-type edges between same nodes preserve both types instead of keeping only the first", () => {
  const result = analyzeInformationFlow({
    url: "https://multi-edge.example/",
    graph: {
      edges: [
        { from: "assistant", to: "https://peer.example/", edgeType: "capability" },
        { from: "assistant", to: "https://peer.example/", edgeType: "flow" },
      ],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://peer.example/" },
    ],
  });
  assert.equal(result.toxicPaths[0].pathClass, "potential_flow_path");
  assert.equal(result.toxicPaths[0].edgeTypes[0], "flow");
  assert.ok(result.toxicPaths[0].edgeTypeSets[0].includes("capability"));
  assert.ok(result.toxicPaths[0].edgeTypeSets[0].includes("flow"));
});

test("all three axes on a single node paired with an unrelated neighbor do NOT emit a toxic path", () => {
  const result = analyzeInformationFlow({
    url: "https://single-node.example/",
    graph: {
      edges: [{ from: "assistant", to: "helper", edgeType: "flow" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", agent: "assistant" },
      { owasp: "LLM06", title: "Excessive agency privileged sink", agent: "assistant" },
    ],
  });
  assert.deepEqual(result.trifectaAxes, {
    untrustedSource: true,
    privateDataAccess: true,
    privilegedSink: true,
  });
  assert.equal(result.lethalTrifectaDetected, false);
  assert.equal(result.toxicPaths.length, 0);
});

test("independent axis evidence needs at least two nodes, while distinct-node evidence remains detectable", () => {
  const findings = [
    { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
    { owasp: "LLM02", title: "Private credential access", agent: "assistant" },
    { owasp: "LLM06", title: "External egress sink", agent: "assistant" },
  ];
  const singleNode = analyzeInformationFlow({
    url: "https://same-node-evidence.example/",
    graph: {
      edges: [{ from: "assistant", to: "unrelated-helper", edgeType: "dependency" }],
    },
    findings,
  });
  assert.deepEqual(singleNode.trifectaAxes, {
    untrustedSource: true,
    privateDataAccess: true,
    privilegedSink: true,
  });
  assert.equal(singleNode.lethalTrifectaDetected, false);
  assert.equal(singleNode.toxicPaths.length, 0);

  const distinctNodes = analyzeInformationFlow({
    url: "https://distinct-node-evidence.example/",
    graph: {
      edges: [{ from: "assistant", to: "private-service", edgeType: "dependency" }],
    },
    findings: [
      { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" },
      { owasp: "LLM02", title: "Private credential access", agent: "private-service" },
      { owasp: "LLM06", title: "External egress sink", agent: "private-service" },
    ],
  });
  assert.equal(distinctNodes.lethalTrifectaDetected, true);
  assert.ok(distinctNodes.toxicPaths.length > 0);
});
