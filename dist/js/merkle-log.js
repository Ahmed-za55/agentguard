/**
 * AgentGuard RFC 6962-Style Append-Only Cryptographic Merkle Tree Transparency Log (v7 — Sprint 20)
 *
 * Domain-separated SHA-256 hashing (0x00 leaf, 0x01 interior node) with verifiable O(log N)
 * Merkle Inclusion Proofs. Zero dependencies; works in both browsers and Node.js 22+.
 */

const LOG_STORAGE_KEY = "agentguard:merkle-transparency-log:v1";
const MAX_LOG_ENTRIES = 64;

function getStorage(storage) {
  if (storage) return storage;
  if (typeof globalThis.localStorage !== "undefined") return globalThis.localStorage;
  return null;
}

function canonicalize(value) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const out = {};
  for (const key of Object.keys(value).sort()) {
    out[key] = canonicalize(value[key]);
  }
  return out;
}

export function canonicalJson(entry) {
  return JSON.stringify(canonicalize(entry));
}

function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim().toLowerCase();
  if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("Invalid hex digest string.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256Hex(bytes) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * RFC 6962 domain-separated leaf hash: SHA-256(0x00 || UTF-8 canonical JSON).
 */
export async function hashLeaf(entry) {
  const payload = new TextEncoder().encode(canonicalJson(entry));
  const buf = new Uint8Array(1 + payload.length);
  buf[0] = 0x00;
  buf.set(payload, 1);
  return sha256Hex(buf);
}

/**
 * RFC 6962 domain-separated interior node hash: SHA-256(0x01 || leftBytes || rightBytes).
 */
export async function hashNode(leftHex, rightHex) {
  const left = hexToBytes(leftHex);
  const right = hexToBytes(rightHex);
  const buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 0x01;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256Hex(buf);
}

/**
 * Builds all bottom-up Merkle tree layers over entries[].
 */
export async function buildMerkleTree(entries = []) {
  const list = Array.isArray(entries) ? entries : [];
  if (list.length === 0) {
    const emptyRoot = await sha256Hex(new Uint8Array(0));
    return {
      rootHex: emptyRoot,
      size: 0,
      leafHashes: [],
      layers: [],
    };
  }

  const leafHashes = await Promise.all(list.map((e) => hashLeaf(e)));
  const layers = [leafHashes];
  let current = leafHashes;

  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      if (i + 1 < current.length) {
        next.push(await hashNode(current[i], current[i + 1]));
      } else {
        // Odd trailing node promoted cleanly per RFC 6962
        next.push(current[i]);
      }
    }
    layers.push(next);
    current = next;
  }

  return {
    rootHex: current[0],
    size: list.length,
    leafHashes,
    layers,
  };
}

/**
 * Computes an O(log N) Merkle inclusion proof for leafIndex in entries[].
 */
export async function generateInclusionProof(entries, leafIndex) {
  const list = Array.isArray(entries) ? entries : [];
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= list.length) {
    throw new Error(`leafIndex ${leafIndex} out of bounds for tree size ${list.length}.`);
  }

  const tree = await buildMerkleTree(list);
  const proof = [];
  let idx = leafIndex;

  for (let layerIdx = 0; layerIdx < tree.layers.length - 1; layerIdx += 1) {
    const layer = tree.layers[layerIdx];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    if (siblingIdx < layer.length) {
      proof.push({
        position: isRight ? "left" : "right",
        hash: layer[siblingIdx],
      });
    }
    idx = Math.floor(idx / 2);
  }

  return {
    leafIndex,
    leafHash: tree.leafHashes[leafIndex],
    rootHex: tree.rootHex,
    treeSize: tree.size,
    proof,
  };
}

/**
 * Verifies an O(log N) Merkle inclusion proof against expectedRootHex.
 */
export async function verifyInclusionProof(entry, leafIndex, proof, expectedRootHex) {
  const leafHash = await hashLeaf(entry);
  let curr = leafHash;
  const steps = [];

  for (const step of Array.isArray(proof) ? proof : []) {
    const next =
      step.position === "left"
        ? await hashNode(step.hash, curr)
        : await hashNode(curr, step.hash);
    steps.push({
      position: step.position,
      siblingHash: step.hash,
      inputHash: curr,
      outputHash: next,
    });
    curr = next;
  }

  return {
    valid: curr === expectedRootHex,
    computedRootHex: curr,
    expectedRootHex,
    leafHash,
    leafIndex,
    steps,
  };
}

export function getLogEntries(storage = null) {
  const store = getStorage(storage);
  if (!store) return [];
  try {
    const raw = store.getItem(LOG_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function clearLogEntries(storage = null) {
  const store = getStorage(storage);
  if (!store) return false;
  store.removeItem(LOG_STORAGE_KEY);
  return true;
}

export function appendLogEntry(auditResult, storage = null) {
  const store = getStorage(storage);
  if (!store || !auditResult?.url) return null;

  const existing = getLogEntries(store);
  const lastSeq = existing.length > 0 ? Number(existing[existing.length - 1].seq || existing.length) : 0;
  const entry = {
    seq: lastSeq + 1,
    timestamp: auditResult.auditedAt || new Date().toISOString(),
    url: String(auditResult.url),
    brand: String(auditResult.brand || ""),
    directScore: auditResult.directScore ?? auditResult.score ?? 0,
    effectiveScore: auditResult.effectiveScore ?? auditResult.score ?? 0,
    grade: String(auditResult.effectiveGrade ?? auditResult.grade ?? "F"),
    manifestSha256: String(auditResult.sha256 || ""),
  };

  const updated = [...existing, entry].slice(-MAX_LOG_ENTRIES);
  store.setItem(LOG_STORAGE_KEY, JSON.stringify(updated));
  return { entry, entries: updated };
}
