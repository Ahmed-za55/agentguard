import test from "node:test";
import assert from "node:assert/strict";
import { analyzeInformationFlow } from "../site/js/taint-analyzer.js";

test("property: analyzeInformationFlow is invariant to finding permutation", () => {
  const f1 = { owasp: "LLM01", title: "Untrusted prompt override", agent: "assistant" };
  const f2 = { owasp: "LLM02", title: "Private credential access", sourceUrl: "https://peer.example/" };
  const f3 = { owasp: "LLM06", title: "Excessive agency privileged sink", sourceUrl: "https://peer.example/" };
  const edges = [{ from: "assistant", to: "https://peer.example/", edgeType: "supply_chain" }];

  const perms = [
    [f1, f2, f3],
    [f3, f1, f2],
    [f2, f3, f1],
    [f2, f1, f3],
  ];
  const base = analyzeInformationFlow({ url: "https://prop.example/", graph: { edges }, findings: perms[0] });
  for (const p of perms.slice(1)) {
    const cur = analyzeInformationFlow({ url: "https://prop.example/", graph: { edges }, findings: p });
    assert.equal(cur.lethalTrifectaDetected, base.lethalTrifectaDetected);
    assert.equal(cur.taintRiskLevel, base.taintRiskLevel);
    assert.equal(cur.toxicPaths.length, base.toxicPaths.length);
  }
});

test("property: duplicating identical single-axis findings never creates a Trifecta path", () => {
  const single = { owasp: "LLM02", title: "Private credential access", agent: "assistant" };
  const res = analyzeInformationFlow({
    url: "https://dup.example/",
    graph: { edges: [{ from: "assistant", to: "https://peer.example/" }] },
    findings: [single, single, single, single, single],
  });
  assert.equal(res.lethalTrifectaDetected, false);
  assert.equal(res.toxicPaths.length, 0);
});

test("property: empty/null inputs never fabricate security labels or paths", () => {
  for (const input of [null, undefined, {}]) {
    const res = analyzeInformationFlow(input);
    assert.equal(res.lethalTrifectaDetected, false);
    assert.equal(res.taintRiskLevel, "none");
    assert.equal(res.toxicPaths.length, 0);
  }
});
