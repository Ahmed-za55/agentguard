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
