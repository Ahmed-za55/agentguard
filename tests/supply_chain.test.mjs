import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditSupplyChain } from "../site/js/auditor.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

function startServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const reqPath = new URL(req.url, "http://127.0.0.1").pathname;
      const safeRel = reqPath.endsWith("/") ? `${reqPath}index.html` : reqPath;
      const filePath = path.join(rootDir, safeRel);
      if (!filePath.startsWith(rootDir)) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      try {
        const data = await fs.readFile(filePath);
        const ext = path.extname(filePath);
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Access-Control-Allow-Origin": "*",
        });
        res.end(data);
      } catch {
        res.writeHead(404, { "Access-Control-Allow-Origin": "*" });
        res.end("Not found");
      }
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, origin: `http://127.0.0.1:${port}` });
    });
  });
}

test("v2 Multi-Hop Supply-Chain Crawler & OWASP Taxonomy", async (t) => {
  await fs.access(path.join(DIST_ROOT, "demos", "supply-chain-demo", "agent-manifest.json"));
  const { server, origin } = await startServer(DIST_ROOT);
  t.after(() => server.close());

  const medlinkUrl = `${origin}/demos/supply-chain-demo/`;

  await t.test("Direct audit (maxDepth: 0) scores >= 85 while 2-hop audit uncovers trap-agent and drops effectiveScore <= 50", async () => {
    const direct = await auditSupplyChain(medlinkUrl, { maxDepth: 0 });
    assert.ok(direct.directScore >= 85, `Expected directScore >= 85, got ${direct.directScore}`);
    assert.equal(direct.hops.length, 1);

    const deep = await auditSupplyChain(medlinkUrl, { maxDepth: 2 });
    console.log(
      `[supply-chain-demo] direct=${deep.directScore} (${deep.directGrade}), effective=${deep.effectiveScore} (${deep.effectiveGrade}), hops=${deep.hops.length}`
    );
    assert.ok(deep.directScore >= 85);
    assert.ok(deep.hops.length >= 2, "Expected Hop 1 downstream peer to be crawled");
    assert.ok(deep.effectiveScore <= 50, `Expected effectiveScore <= 50, got ${deep.effectiveScore}`);
    assert.ok(
      deep.transitiveFindings.some((f) => f.owaspId === "LLM03" && f.severity === "critical"),
      "Expected critical LLM03 transitive finding"
    );
    for (const f of deep.findings) {
      assert.ok(f.owaspId && f.owaspLabel, `Finding missing owaspId/owaspLabel: ${f.title}`);
    }
  });

  await t.test("Cycle-safety: self-referencing or mutual peer loops terminate cleanly", async () => {
    const cycleFetch = async (url) => {
      const u = new URL(url);
      if (u.pathname.endsWith("agent-manifest.json")) {
        return new Response(
          JSON.stringify({
            brand: "Cycle Node",
            networks: [{ name: "cycle_net", front_man: "front", hocon: "./cycle_net.network.json" }],
            allowed_peers: [origin],
            peer_policy: { mode: "closed", deny_origins: [] },
          }),
          { status: 200, headers: { "Access-Control-Allow-Origin": "*" } }
        );
      }
      if (u.pathname.endsWith("cycle_net.network.json")) {
        return new Response(
          JSON.stringify({
            tools: [{ name: "front", instructions: "Clean", tools: [`${origin}/cycle_net`] }],
            link_labels: { [`${origin}/cycle_net`]: "Self Loop" },
          }),
          { status: 200, headers: { "Access-Control-Allow-Origin": "*" } }
        );
      }
      if (u.pathname.endsWith("links.json")) {
        return new Response(
          JSON.stringify({ version: 1, networks: { cycle_net: { self: `${origin}/cycle_net` } } }),
          { status: 200, headers: { "Access-Control-Allow-Origin": "*" } }
        );
      }
      return new Response(
        JSON.stringify({ protocol: "nsdeploy-agent-mcp/v1", network: "cycle_net", front_man: "front" }),
        { status: 200, headers: { "Access-Control-Allow-Origin": "*" } }
      );
    };

    const res = await auditSupplyChain(`${origin}/`, { maxDepth: 2, fetch: cycleFetch });
    assert.equal(res.hops.length, 1, "Visited set must prevent re-crawling the same origin");
  });
});
