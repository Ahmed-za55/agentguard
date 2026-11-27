import test from "node:test";
import assert from "node:assert/strict";
import {
  hashLeaf,
  hashNode,
  buildMerkleTree,
  generateInclusionProof,
  verifyInclusionProof,
  appendLogEntry,
  getLogEntries,
  clearLogEntries,
  canonicalJson,
} from "../site/js/merkle-log.js";

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(k, String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
  };
}

test("v7 Sprint 20 RFC 6962 Merkle Tree Transparency Log", async (t) => {
  await t.test("domain separation: hashLeaf(x) != raw SHA-256(x) and hashNode(a,b) != hashNode(b,a)", async () => {
    const sample = { seq: 1, url: "https://novabio.example/", effectiveScore: 100 };
    const leafHex = await hashLeaf(sample);
    const rawDigest = await globalThis.crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(canonicalJson(sample))
    );
    const rawHex = Array.from(new Uint8Array(rawDigest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    assert.notEqual(leafHex, rawHex);

    const leafB = await hashLeaf({ seq: 2, url: "https://quickdeal.example/", effectiveScore: 0 });
    const ab = await hashNode(leafHex, leafB);
    const ba = await hashNode(leafB, leafHex);
    assert.notEqual(ab, ba);
  });

  await t.test("Merkle trees of size 1, 2, 5, and 8 verify inclusion proofs for EVERY leaf index", async () => {
    for (const size of [1, 2, 5, 8]) {
      const entries = Array.from({ length: size }, (_, i) => ({
        seq: i + 1,
        url: `https://agent-${i}.example/`,
        effectiveScore: 100 - i * 5,
      }));
      const tree1 = await buildMerkleTree(entries);
      const tree2 = await buildMerkleTree(entries);
      assert.equal(tree1.rootHex, tree2.rootHex, `Deterministic root for size ${size}`);
      assert.equal(tree1.size, size);

      for (let idx = 0; idx < size; idx += 1) {
        const proofObj = await generateInclusionProof(entries, idx);
        const verification = await verifyInclusionProof(
          entries[idx],
          idx,
          proofObj.proof,
          tree1.rootHex
        );
        assert.equal(
          verification.valid,
          true,
          `Inclusion proof failed for size=${size}, leafIndex=${idx}`
        );
      }
    }
  });

  await t.test("tampering 1 byte of entry or sibling hash causes verifyInclusionProof to fail", async () => {
    const entries = [
      { seq: 1, url: "https://a.example/", effectiveScore: 100 },
      { seq: 2, url: "https://b.example/", effectiveScore: 95 },
      { seq: 3, url: "https://c.example/", effectiveScore: 80 },
      { seq: 4, url: "https://d.example/", effectiveScore: 50 },
    ];
    const tree = await buildMerkleTree(entries);
    const proofObj = await generateInclusionProof(entries, 1);

    const tamperedEntry = { ...entries[1], effectiveScore: 96 };
    const badEntryCheck = await verifyInclusionProof(
      tamperedEntry,
      1,
      proofObj.proof,
      tree.rootHex
    );
    assert.equal(badEntryCheck.valid, false);

    const tamperedProof = proofObj.proof.map((step, i) =>
      i === 0
        ? { ...step, hash: (step.hash[0] === "0" ? "1" : "0") + step.hash.slice(1) }
        : step
    );
    const badProofCheck = await verifyInclusionProof(
      entries[1],
      1,
      tamperedProof,
      tree.rootHex
    );
    assert.equal(badProofCheck.valid, false);
  });

  await t.test("appendLogEntry, getLogEntries, and clearLogEntries persist via storage adapter", () => {
    const storage = createMemoryStorage();
    assert.deepEqual(getLogEntries(storage), []);

    appendLogEntry(
      { url: "https://clean.example/", brand: "NovaBio", score: 100, grade: "A+", sha256: "abc" },
      storage
    );
    appendLogEntry(
      { url: "https://trap.example/", brand: "QuickDeal", score: 0, grade: "F", sha256: "def" },
      storage
    );

    const list = getLogEntries(storage);
    assert.equal(list.length, 2);
    assert.equal(list[0].seq, 1);
    assert.equal(list[1].seq, 2);
    assert.equal(list[1].brand, "QuickDeal");

    clearLogEntries(storage);
    assert.deepEqual(getLogEntries(storage), []);
  });
});
