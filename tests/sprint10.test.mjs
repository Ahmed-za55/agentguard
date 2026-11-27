import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  recordAuditSnapshot,
  computeSecurityDrift,
  getAuditHistory,
  clearAuditHistory,
  renderDriftSparklineSvg,
} from "../site/js/drift.js";
import { buildThreatMatrix } from "../site/js/threat-matrix.js";
import { auditSupplyChain } from "../site/js/auditor.js";
import { generateExecutiveReportHtml } from "../site/js/report-export.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

test("v4 Sprint 10 Drift Monitor & MITRE ATLAS x OWASP Threat Matrix", async (t) => {
  await t.test("recordAuditSnapshot + computeSecurityDrift tracks baseline, stable, tampered_drift, improved, and SVG sparkline", () => {
    const store = createMemoryStorage();
    const url = "https://example.test/agent/";

    const baseAudit = {
      url,
      directScore: 100,
      effectiveScore: 100,
      grade: "A+",
      sha256: "a".repeat(64),
      findings: [],
    };
    const d0 = computeSecurityDrift(url, baseAudit, store);
    assert.equal(d0.status, "baseline");
    assert.equal(d0.hasHistory, false);
    recordAuditSnapshot(baseAudit, { decision: "ALLOW" }, store);

    const d1 = computeSecurityDrift(url, baseAudit, store);
    assert.equal(d1.status, "stable");
    assert.equal(d1.hasHistory, true);
    recordAuditSnapshot(baseAudit, { decision: "ALLOW" }, store);

    const tamperedAudit = {
      ...baseAudit,
      effectiveScore: 40,
      grade: "F",
      sha256: "b".repeat(64),
    };
    const d2 = computeSecurityDrift(url, tamperedAudit, store);
    assert.equal(d2.status, "tampered_drift");
    assert.equal(d2.sha256Changed, true);
    assert.equal(d2.effectiveDelta, -60);
    recordAuditSnapshot(tamperedAudit, { decision: "DENY" }, store);

    const recoveredAudit = {
      ...baseAudit,
      effectiveScore: 95,
      grade: "A+",
      sha256: "c".repeat(64),
    };
    const d3 = computeSecurityDrift(url, recoveredAudit, store);
    assert.equal(d3.status, "improved");
    assert.equal(d3.effectiveDelta, 55);
    recordAuditSnapshot(recoveredAudit, { decision: "ALLOW" }, store);

    const hist = getAuditHistory(url, store);
    assert.equal(hist.length, 4);
    const svg = renderDriftSparklineSvg(hist);
    assert.match(svg, /^<svg /);
    assert.match(svg, /<polyline/);
    assert.match(svg, /<circle/);

    clearAuditHistory(url, store);
    assert.equal(getAuditHistory(url, store).length, 0);
  });

  await t.test("buildThreatMatrix and generateExecutiveReportHtml on clean-agent vs trap-agent", async () => {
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

    const cleanAudit = await auditSupplyChain(`http://127.0.0.1:${port}/demos/clean-agent/`, { maxDepth: 0 });
    const cleanMatrix = buildThreatMatrix(cleanAudit);
    assert.equal(cleanMatrix.totalCount, 8);
    assert.equal(cleanMatrix.defendedCount, 8);
    assert.equal(cleanMatrix.exposedCount, 0);

    const trapAudit = await auditSupplyChain(`http://127.0.0.1:${port}/demos/trap-agent/`, { maxDepth: 0 });
    const trapMatrix = buildThreatMatrix(trapAudit);
    assert.equal(trapMatrix.totalCount, 8);
    assert.ok(trapMatrix.exposedCount >= 5, `Expected >= 5 exposed vectors on trap-agent, got ${trapMatrix.exposedCount}`);

    const html = generateExecutiveReportHtml(trapAudit, null, null, trapMatrix);
    assert.match(html, /MITRE ATLAS &times; OWASP Threat-Model Coverage Matrix/);
    assert.match(html, /AML\.T0051\.002/);
  });
});
