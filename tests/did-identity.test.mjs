import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditSupplyChain } from "../site/js/auditor.js";
import { generateAuditorKeyPair } from "../site/js/attestation.js";
import {
  deriveDidWeb,
  resolveDidWebDocument,
  generateDidDocument,
  issueVerifiableSecurityCredential,
  verifyVerifiableCredential,
} from "../site/js/did-identity.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DIST_ROOT = path.resolve(ROOT, "dist");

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

test("v8 Sprint 22 W3C did:web Decentralized Agent Identity & Verifiable Credentials", async (t) => {
  await t.test("deriveDidWeb converts URLs to canonical W3C did:web identifiers", () => {
    assert.equal(
      deriveDidWeb("https://ahmed-za55.github.io/agentguard/"),
      "did:web:ahmed-za55.github.io:agentguard"
    );
    assert.equal(
      deriveDidWeb("http://127.0.0.1:8080/demos/clean-agent/"),
      "did:web:127.0.0.1%3A8080:demos:clean-agent"
    );
  });

  await t.test("auditing demos/clean-agent/ resolves did.json and verifies keyBoundToAttestation", async () => {
    const server = await startStaticServer(DIST_ROOT);
    t.after(() => server.close());
    const { port } = server.address();

    const clean = await auditSupplyChain(`http://127.0.0.1:${port}/demos/clean-agent/`, { maxDepth: 1 });
    assert.equal(clean.score, 100);
    assert.equal(clean.grade, "A+");
    assert.equal(clean.didIdentity.found, true);
    assert.equal(clean.didIdentity.validStructure, true);
    assert.equal(clean.didIdentity.keyBoundToAttestation, true);
    assert.equal(clean.didIdentity.status, "VERIFIED_KEY_BOUND");
  });

  await t.test("issueVerifiableSecurityCredential and verifyVerifiableCredential verify valid VCs and reject tampered VCs", async () => {
    const keys = await generateAuditorKeyPair();
    const auditMock = {
      url: "https://novabio.example/agent-site/",
      brand: "NovaBio Research Assistant",
      sha256: "33cabe851c2a29d97572beada104e9834e3c07d04232244f39c5cbdc6915b28a",
      directScore: 100,
      effectiveScore: 100,
      grade: "A+",
      formalVerification: { allProven: true },
    };

    const vc = await issueVerifiableSecurityCredential(
      auditMock,
      "did:web:ahmed-za55.github.io:agentguard",
      keys.privateKeyJwk,
      keys.publicKeyJwk,
      keys.keyId
    );
    const ok = await verifyVerifiableCredential(vc);
    assert.equal(ok.valid, true);
    assert.equal(ok.subjectId, "did:web:novabio.example:agent-site");

    const tampered = structuredClone(vc);
    tampered.credentialSubject.effectiveScore = 99;
    const bad = await verifyVerifiableCredential(tampered);
    assert.equal(bad.valid, false);
  });

  await t.test("dist/.well-known/did.json and dist/demos/clean-agent/.well-known/did.json exist and generateDidDocument is valid", () => {
    assert.equal(fs.existsSync(path.join(DIST_ROOT, ".well-known", "did.json")), true);
    assert.equal(fs.existsSync(path.join(DIST_ROOT, "demos", "clean-agent", ".well-known", "did.json")), true);

    const doc = generateDidDocument("https://ahmed-za55.github.io/agentguard/", { kty: "EC", crv: "P-256", x: "a", y: "b" }, "k1");
    assert.equal(doc.id, "did:web:ahmed-za55.github.io:agentguard");
    assert.equal(doc.service[0].type, "OpenAgenticWebManifest");
  });
});
