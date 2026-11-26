/**
 * AgentGuard Cryptographic Trust Attestation Engine (v3 - Sprint 5)
 * Zero-dependency WebCrypto (ECDSA P-256 / SHA-256) module compatible with
 * modern browsers and Node.js 22+.
 */

function toBase64Url(uint8) {
  let bin = "";
  for (let i = 0; i < uint8.length; i++) {
    bin += String.fromCharCode(uint8[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function sortDeep(value) {
  if (Array.isArray(value)) {
    return value.map(sortDeep);
  }
  if (value && typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        sorted[key] = sortDeep(value[key]);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Deterministic deep-sorted JSON serialization for reproducible ECDSA signatures.
 */
export function canonicalizeAttestationPayload(payload) {
  return JSON.stringify(sortDeep(payload));
}

async function computeJwkKeyId(publicKeyJwk) {
  const canonicalThumb = canonicalizeAttestationPayload({
    crv: publicKeyJwk.crv,
    kty: publicKeyJwk.kty,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
  });
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonicalThumb)
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 16);
}

/**
 * Generate an ECDSA P-256 keypair and export JWK representations + keyId.
 */
export async function generateAuditorKeyPair() {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicKeyJwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateKeyJwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.privateKey);
  const keyId = await computeJwkKeyId(publicKeyJwk);
  return { publicKeyJwk, privateKeyJwk, keyId };
}

/**
 * Create and sign an AgentGuard Trust Attestation using ECDSA P-256 + SHA-256.
 */
export async function createSignedAttestation(
  auditResult,
  privateKeyJwk,
  publicKeyJwk,
  { issuer = "AgentGuard", ttlDays = 30 } = {}
) {
  const issuedMs = Date.now();
  const issuedAt = new Date(issuedMs).toISOString();
  const expiresAt = new Date(issuedMs + ttlDays * 86400 * 1000).toISOString();

  const payload = {
    schema: "agentguard-attestation/v1",
    issuer,
    issuedAt,
    expiresAt,
    subject: {
      url: auditResult.url,
      brand: auditResult.brand,
      conformancePassed: Boolean(auditResult.conformancePassed),
      directScore: auditResult.directScore ?? auditResult.score,
      effectiveScore: auditResult.effectiveScore ?? auditResult.score,
      grade: auditResult.grade,
      manifestSha256: auditResult.sha256,
      owaspSummary: auditResult.owaspSummary || {},
    },
  };

  const privateKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    privateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const canonicalBytes = new TextEncoder().encode(canonicalizeAttestationPayload(payload));
  const rawSig = await globalThis.crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    canonicalBytes
  );

  const keyId = await computeJwkKeyId(publicKeyJwk);

  return {
    payload,
    signature: toBase64Url(new Uint8Array(rawSig)),
    publicKeyJwk,
    keyId,
  };
}

/**
 * Verify a signed AgentGuard Trust Attestation against its embedded public key,
 * expiration timestamp, and optional live manifest SHA-256.
 */
export async function verifySignedAttestation(attestation, currentLiveSha256 = null) {
  const keyId = attestation?.keyId || null;
  try {
    if (!attestation?.payload || !attestation?.signature || !attestation?.publicKeyJwk) {
      return {
        valid: false,
        signatureValid: false,
        expired: false,
        hashMatched: false,
        keyId,
        reason: "Malformed attestation: missing payload, signature, or publicKeyJwk.",
      };
    }

    const publicKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      attestation.publicKeyJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );

    const canonicalBytes = new TextEncoder().encode(
      canonicalizeAttestationPayload(attestation.payload)
    );
    const sigBytes = fromBase64Url(attestation.signature);
    const signatureValid = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      sigBytes,
      canonicalBytes
    );

    const expiresMs = Date.parse(attestation.payload.expiresAt);
    const expired = Number.isNaN(expiresMs) ? true : Date.now() > expiresMs;

    const hashMatched =
      currentLiveSha256 === null
        ? true
        : attestation.payload?.subject?.manifestSha256 === currentLiveSha256;

    const valid = Boolean(signatureValid && !expired && hashMatched);

    let reason = "ECDSA P-256 signature, expiration, and manifest SHA-256 verified.";
    if (!signatureValid) {
      reason = "ECDSA P-256 signature verification failed (forged or tampered payload).";
    } else if (expired) {
      reason = `Attestation expired at ${attestation.payload.expiresAt}.`;
    } else if (!hashMatched) {
      reason = "Post-signing tampering detected: live manifest SHA-256 does not match signed attestation.";
    }

    return {
      valid,
      signatureValid,
      expired,
      hashMatched,
      keyId,
      reason,
    };
  } catch (err) {
    return {
      valid: false,
      signatureValid: false,
      expired: false,
      hashMatched: false,
      keyId,
      reason: `Verification error: ${err.message}`,
    };
  }
}
