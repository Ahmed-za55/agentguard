import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditAgenticSite } from "../site/js/auditor.js";
import {
  generateAuditorKeyPair,
  createSignedAttestation,
  verifySignedAttestation,
} from "../site/js/attestation.js";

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

test("v3 Sprint 5 Cryptographic Trust Attestations (ECDSA P-256)", async (t) => {
  const { server, origin } = await startServer(DIST_ROOT);
  t.after(() => server.close());

  const cleanAudit = await auditAgenticSite(`${origin}/demos/clean-agent/`);

  await t.test("keypair generation, signing, and verification succeed", async () => {
    const keys = await generateAuditorKeyPair();
    assert.match(keys.keyId, /^[a-f0-9]{16}$/);

    const att = await createSignedAttestation(cleanAudit, keys.privateKeyJwk, keys.publicKeyJwk);
    const ver = await verifySignedAttestation(att, cleanAudit.sha256);

    assert.equal(ver.valid, true);
    assert.equal(ver.signatureValid, true);
    assert.equal(ver.expired, false);
    assert.equal(ver.hashMatched, true);
  });

  await t.test("tampering 1 byte of signed payload fails ECDSA verification", async () => {
    const keys = await generateAuditorKeyPair();
    const att = await createSignedAttestation(cleanAudit, keys.privateKeyJwk, keys.publicKeyJwk);
    const tampered = structuredClone(att);
    tampered.payload.subject.brand = `${tampered.payload.subject.brand}!`;

    const ver = await verifySignedAttestation(tampered, cleanAudit.sha256);
    assert.equal(ver.valid, false);
    assert.equal(ver.signatureValid, false);
  });

  await t.test("valid signature paired with mismatched live manifest SHA-256 detects rug-pull", async () => {
    const keys = await generateAuditorKeyPair();
    const att = await createSignedAttestation(cleanAudit, keys.privateKeyJwk, keys.publicKeyJwk);

    const ver = await verifySignedAttestation(att, "f".repeat(64));
    assert.equal(ver.valid, false);
    assert.equal(ver.signatureValid, true);
    assert.equal(ver.hashMatched, false);
  });

  await t.test("auditing demos/clean-agent/ automatically discovers and verifies .well-known/agentguard-attestation.json", async () => {
    assert.ok(cleanAudit.attestationVerification, "Expected attestationVerification on clean-agent");
    assert.equal(cleanAudit.attestationVerification.valid, true);
    assert.equal(cleanAudit.attestationVerification.signatureValid, true);
    assert.equal(cleanAudit.attestationVerification.hashMatched, true);
    assert.ok(
      cleanAudit.findings.some((f) => f.severity === "pass" && f.title.includes("ECDSA P-256")),
      "Expected pass finding for verified ECDSA P-256 attestation"
    );
  });
});
