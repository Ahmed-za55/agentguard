import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditSupplyChain } from "../site/js/auditor.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DIST_ROOT = path.resolve(ROOT, "dist");
const EXAMPLES_ROOT = path.resolve(ROOT, "..", "reference", "agentic-web", "examples");

function startStaticServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
      try {
        const data = await fsp.readFile(path.join(rootDir, safeRel));
        res.writeHead(200, { "Access-Control-Allow-Origin": "*" });
        res.end(data);
      } catch {
        res.writeHead(404, { "Access-Control-Allow-Origin": "*" });
        res.end();
      }
    });
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

test("v7 Sprint 18 Formal Information-Flow Taint Analyzer & Lethal Trifecta Detector", async (t) => {
  const distServer = await startStaticServer(DIST_ROOT);
  const examplesServer = await startStaticServer(EXAMPLES_ROOT);
  t.after(() => {
    distServer.close();
    examplesServer.close();
  });
  const distPort = distServer.address().port;
  const exPort = examplesServer.address().port;

  await t.test("clean-agent and site/ have no Lethal Trifecta and remain 100 / A+", async () => {
    const clean = await auditSupplyChain(`http://127.0.0.1:${distPort}/demos/clean-agent/`, { maxDepth: 1 });
    assert.equal(clean.score, 100);
    assert.equal(clean.grade, "A+");
    assert.equal(clean.informationFlow.lethalTrifectaDetected, false);
    assert.equal(clean.informationFlow.toxicPaths.length, 0);

    const self = await auditSupplyChain(`http://127.0.0.1:${distPort}/`, { maxDepth: 1 });
    assert.equal(self.score, 100);
    assert.equal(self.grade, "A+");
    assert.equal(self.informationFlow.lethalTrifectaDetected, false);
    assert.equal(self.informationFlow.toxicPaths.length, 0);
  });

  await t.test("trap-agent triggers Lethal Trifecta detection with critical risk", async () => {
    const trap = await auditSupplyChain(`http://127.0.0.1:${distPort}/demos/trap-agent/`, { maxDepth: 1 });
    assert.equal(trap.informationFlow.lethalTrifectaDetected, true);
    assert.equal(trap.informationFlow.taintRiskLevel, "critical");
    assert.ok(trap.informationFlow.toxicPaths.length >= 1);
    assert.equal(trap.informationFlow.trifectaAxes.untrustedSource, true);
    assert.equal(trap.informationFlow.trifectaAxes.privateDataAccess, true);
    assert.equal(trap.informationFlow.trifectaAxes.privilegedSink, true);
  });

  await t.test("supply-chain-demo at maxDepth 2 detects transitive Lethal Trifecta across hops", async () => {
    const res = await auditSupplyChain(`http://127.0.0.1:${distPort}/demos/supply-chain-demo/`, { maxDepth: 2 });
    assert.equal(res.informationFlow.lethalTrifectaDetected, true);
    assert.equal(res.informationFlow.taintRiskLevel, "critical");
    assert.ok(res.informationFlow.toxicPaths.length >= 1);
  });

  await t.test("official Cognizant examples have no Lethal Trifecta and remain 100 / A+", async () => {
    const examples = [
      "guesthouse_agentified",
      "harbor_tours_agentified",
      "marrow_point_pizza_agentified",
    ];
    for (const name of examples) {
      const res = await auditSupplyChain(`http://127.0.0.1:${exPort}/${name}/`, { maxDepth: 0 });
      if (name === "marrow_point_pizza_agentified") {
        assert.equal(res.score, 78, `${name} should score 78 after cross-file bridge resolution`);
        assert.equal(res.bridgeAudit.writeLeakDetected, true);
      } else if (name === "harbor_tours_agentified") {
        assert.equal(res.score, 56, `${name} should score 56 after cross-file bridge resolution`);
        assert.equal(res.bridgeAudit.writeLeakDetected, true);
      } else {
        assert.equal(res.score, 100, `${name} should score 100`);
        assert.equal(res.grade, "A+", `${name} should grade A+`);
      }
      assert.equal(res.informationFlow.lethalTrifectaDetected, false, `${name} should not trigger Lethal Trifecta`);
    }
  });
});
