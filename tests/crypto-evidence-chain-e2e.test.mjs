import test from "node:test";
import assert from "node:assert/strict";

import {
  generateAuditorKeyPair,
  createSignedAttestation,
  verifySignedAttestation,
} from "../site/js/attestation.js";
import {
  deriveDidWeb,
  generateDidDocument,
  issueVerifiableSecurityCredential,
  verifyVerifiableCredential,
} from "../site/js/did-identity.js";
import {
  buildMerkleTree,
  generateInclusionProof,
  verifyInclusionProof,
} from "../site/js/merkle-log.js";

test("TASK 006 E2E crypto evidence chain: binds ECDSA attestation, did:web, VC, and Merkle proof, and rejects tampering at every layer", async () => {
  const issuerUrl = "https://ahmed-za55.github.io/agentguard";
  const targetUrl = "https://example.org";
  const manifestSha256 = "a".repeat(64);
  const rotatedSha256 = "b".repeat(64);

  const auditResult = {
    url: targetUrl,
    brand: "Example Agent",
    conformancePassed: true,
    directScore: 92,
    effectiveScore: 92,
    grade: "A",
    sha256: manifestSha256,
    owaspSummary: { LLM01: "pass", LLM06: "pass" },
    formalVerification: { allProven: true },
  };

  // 1) Keypair + did:web document
  const { publicKeyJwk, privateKeyJwk, keyId } = await generateAuditorKeyPair();
  const issuerDid = deriveDidWeb(issuerUrl);
  const didDoc = generateDidDocument(issuerUrl, publicKeyJwk, keyId);
  assert.equal(didDoc.id, issuerDid);
  assert.ok(Array.isArray(didDoc.verificationMethod) && didDoc.verificationMethod.length >= 1);

  // 2) Signed attestation: valid, rug-pull rejected, payload tamper rejected
  const attestation = await createSignedAttestation(
    auditResult,
    privateKeyJwk,
    publicKeyJwk,
    { issuer: issuerDid, ttlDays: 30 }
  );
  const okAtt = await verifySignedAttestation(attestation, manifestSha256);
  assert.equal(okAtt.valid, true);
  assert.equal(okAtt.signatureValid, true);
  assert.equal(okAtt.hashMatched, true);
  assert.equal(okAtt.expired, false);

  const rugPullAtt = await verifySignedAttestation(attestation, rotatedSha256);
  assert.equal(rugPullAtt.valid, false);
  assert.equal(rugPullAtt.hashMatched, false);
  assert.equal(rugPullAtt.signatureValid, true);

  const tamperedAtt = structuredClone(attestation);
  tamperedAtt.payload.subject.effectiveScore = 100;
  const badAtt = await verifySignedAttestation(tamperedAtt, manifestSha256);
  assert.equal(badAtt.valid, false);
  assert.equal(badAtt.signatureValid, false);

  // 3) W3C Verifiable Credential: valid, tamper rejected
  const vc = await issueVerifiableSecurityCredential(
    auditResult,
    issuerDid,
    privateKeyJwk,
    publicKeyJwk,
    keyId
  );
  assert.equal(vc.issuer, issuerDid);
  assert.equal(vc.credentialSubject.manifestSha256, manifestSha256);
  assert.equal(vc.proof.verificationMethod, `${issuerDid}#${keyId}`);

  const okVc = await verifyVerifiableCredential(vc);
  assert.equal(okVc.valid, true);

  const tamperedVc = structuredClone(vc);
  tamperedVc.credentialSubject.effectiveScore = 100;
  const badVc = await verifyVerifiableCredential(tamperedVc);
  assert.equal(badVc.valid, false);

  // 4) RFC 6962 Merkle transparency log: inclusion proof valid, tamper rejected
  const entries = [
    {
      seq: 0,
      type: "attestation",
      keyId: attestation.keyId,
      signature: attestation.signature,
      manifestSha256,
    },
    {
      seq: 1,
      type: "verifiable_credential",
      issuer: vc.issuer,
      jws: vc.proof.jws,
      manifestSha256,
    },
  ];
  const tree = await buildMerkleTree(entries);
  assert.ok(tree && typeof tree.rootHex === "string" && tree.rootHex.length === 64);

  const inclusion = await generateInclusionProof(entries, 0);
  assert.equal(inclusion.rootHex, tree.rootHex);
  const okProof = await verifyInclusionProof(entries[0], 0, inclusion.proof, tree.rootHex);
  assert.equal(okProof.valid, true);
  assert.equal(okProof.computedRootHex, tree.rootHex);

  const tamperedEntry = { ...entries[0], manifestSha256: rotatedSha256 };
  const badProof = await verifyInclusionProof(tamperedEntry, 0, inclusion.proof, tree.rootHex);
  assert.equal(badProof.valid, false);
  assert.notEqual(badProof.computedRootHex, tree.rootHex);
});
