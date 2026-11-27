import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { computeSecurityPosture, renderPostureRadarSvg } from "../site/js/posture.js";
import { auditSupplyChain } from "../site/js/auditor.js";
import { generateExecutiveReportHtml } from "../site/js/report-export.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

test("v6 Sprint 17 4-Axis Security Posture Radar & Breakdown", async (t) => {
  const server = http.createServer(async (req, res) => {
    const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
    const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
    try {
      const data = await fs.readFile(path.join(DIST_ROOT, safeRel));
      res.writeHead(200, { "Access-Control-Allow-Origin": "*" });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const { port } = server.address();

  const cleanAudit = await auditSupplyChain(`http://127.0.0.1:${port}/demos/clean-agent/`, { maxDepth: 2 });
  const trapAudit = await auditSupplyChain(`http://127.0.0.1:${port}/demos/trap-agent/`, { maxDepth: 2 });
  const supplyAudit = await auditSupplyChain(`http://127.0.0.1:${port}/demos/supply-chain-demo/`, { maxDepth: 2 });

  const axis = (posture, id) => posture.axes.find((a) => a.id === id)?.score;

  await t.test("clean-agent scores >= 95 on all 4 axes", () => {
    const p = computeSecurityPosture(cleanAudit);
    assert.ok(p.overallBalancedScore >= 95);
    for (const a of p.axes) {
      assert.ok(a.score >= 95, `Expected ${a.id} >= 95, got ${a.score}`);
    }
  });

  await t.test("trap-agent scores <= 30 on promptAndSchema and <= 40 on supplyChain", () => {
    const p = computeSecurityPosture(trapAudit);
    assert.ok(axis(p, "promptAndSchema") <= 30);
    assert.ok(axis(p, "supplyChain") <= 40);
  });

  await t.test("supply-chain-demo keeps conformance >= 90 while dropping supplyChain <= 40", () => {
    const p = computeSecurityPosture(supplyAudit);
    assert.ok(axis(p, "conformance") >= 90, `Expected conformance >= 90, got ${axis(p, "conformance")}`);
    assert.ok(axis(p, "supplyChain") <= 40, `Expected supplyChain <= 40, got ${axis(p, "supplyChain")}`);
  });

  await t.test("renderPostureRadarSvg returns valid escaped SVG and report-export includes posture", () => {
    const p = computeSecurityPosture(cleanAudit);
    const svg = renderPostureRadarSvg(p);
    assert.match(svg, /^<svg /);
    assert.match(svg, /<polygon /);
    assert.equal(/<script/i.test(svg), false);

    const html = generateExecutiveReportHtml(cleanAudit);
    assert.match(html, /4-Axis Security Posture/);
  });
});
