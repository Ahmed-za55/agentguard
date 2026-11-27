/**
 * AgentGuard W3C did:web Decentralized Agent Identity Resolver & Verifiable Credential Issuer (v8 — Sprint 22)
 *
 * Aligned with W3C DID Core, did:web, W3C Verifiable Credentials v1, and MIT Media Lab Project NANDA.
 * Zero-dependency ES module compatible with modern browsers and Node.js 22+.
 */

import { safeFetchText, sanitizeJsonObject, validateTargetUrl } from "./security-utils.js";
import { canonicalizeAttestationPayload } from "./attestation.js";

function toBase64Url(uint8) {
  let bin = "";
  for (let i = 0; i < uint8.length; i += 1) {
    bin += String.fromCharCode(uint8[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const clean = String(str || "");
  const padded = clean.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (clean.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

async function computeJwkKeyId(publicKeyJwk) {
  const canonicalThumb = canonicalizeAttestationPayload({
    crv: publicKeyJwk?.crv,
    kty: publicKeyJwk?.kty,
    x: publicKeyJwk?.x,
    y: publicKeyJwk?.y,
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
 * Derives a canonical W3C did:web identifier from an http(s):// site URL.
 */
export function deriveDidWeb(siteUrl) {
  const validated = validateTargetUrl(siteUrl);
  const u = new URL(validated);
  const host = u.port ? `${u.hostname.toLowerCase()}%3A${u.port}` : u.hostname.toLowerCase();
  const segments = u.pathname.split("/").filter(Boolean).map((s) => encodeURIComponent(s));
  return segments.length > 0 ? `did:web:${host}:${segments.join(":")}` : `did:web:${host}`;
}

/**
 * Generates a W3C DID Core did.json document for an Open Agentic Website.
 */
export function generateDidDocument(siteUrl, publicKeyJwk, keyId = "key-1") {
  const did = deriveDidWeb(siteUrl);
  const vmId = `${did}#${keyId}`;
  const manifestUrl = new URL("./agent-manifest.json", validateTargetUrl(siteUrl)).toString();

  return {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/suites/jws-2020/v1",
    ],
    id: did,
    verificationMethod: [
      {
        id: vmId,
        type: "JsonWebKey2020",
        controller: did,
        publicKeyJwk,
      },
    ],
    assertionMethod: [vmId],
    service: [
      {
        id: `${did}#agent-manifest`,
        type: "OpenAgenticWebManifest",
        serviceEndpoint: manifestUrl,
      },
    ],
  };
}

/**
 * Resolves <siteUrl>/.well-known/did.json (fallback <siteUrl>/did.json),
 * validates W3C DID Core structure, and checks cryptographic binding to attestationVerification.
 */
export async function resolveDidWebDocument(
  siteUrl,
  attestationVerification = null,
  fetchImpl = globalThis.fetch
) {
  let derivedDid = "";
  try {
    derivedDid = deriveDidWeb(siteUrl);
  } catch (err) {
    return {
      derivedDid: "",
      found: false,
      validStructure: false,
      keyBoundToAttestation: false,
      documentId: null,
      verificationMethodsCount: 0,
      serviceEndpoints: [],
      status: "INVALID",
      reason: `Invalid site URL for did:web: ${err.message}`,
    };
  }

  const base = siteUrl.endsWith("/") ? siteUrl : `${siteUrl}/`;
  const candidates = [`${base}.well-known/did.json`, `${base}did.json`];

  let doc = null;
  let resolvedFrom = null;

  for (const url of candidates) {
    try {
      const res = await safeFetchText(url, { fetchImpl });
      if (res.ok && res.text) {
        const parsed = sanitizeJsonObject(JSON.parse(res.text));
        if (parsed && typeof parsed === "object") {
          doc = parsed;
          resolvedFrom = url;
          break;
        }
      }
    } catch {
      // try next candidate silently
    }
  }

  if (!doc) {
    return {
      derivedDid,
      found: false,
      validStructure: false,
      keyBoundToAttestation: false,
      documentId: null,
      verificationMethodsCount: 0,
      serviceEndpoints: [],
      status: "NOT_PUBLISHED",
      reason: "No /.well-known/did.json or /did.json published at target.",
    };
  }

  const hasContext =
    Array.isArray(doc["@context"])
      ? doc["@context"].length > 0
      : typeof doc["@context"] === "string" && doc["@context"].length > 0;
  const hasId = typeof doc.id === "string" && doc.id.startsWith("did:web:");
  const vms = Array.isArray(doc.verificationMethod) ? doc.verificationMethod : [];
  const hasValidVm = vms.some((vm) => vm && typeof vm === "object" && vm.publicKeyJwk && vm.id);
  const services = Array.isArray(doc.service) ? doc.service : [];
  const serviceEndpoints = services
    .map((s) => s?.serviceEndpoint)
    .filter((ep) => typeof ep === "string" && ep.length > 0);

  const validStructure = Boolean(hasContext && hasId && hasValidVm);
  if (!validStructure) {
    return {
      derivedDid,
      found: true,
      resolvedFrom,
      validStructure: false,
      keyBoundToAttestation: false,
      documentId: doc.id || null,
      verificationMethodsCount: vms.length,
      serviceEndpoints,
      status: "INVALID",
      reason: "did.json is missing required W3C DID Core fields (@context, id, or verificationMethod[].publicKeyJwk).",
    };
  }

  // Check Cryptographic Identity-to-Attestation Binding
  let keyBoundToAttestation = false;
  const attKeyId = attestationVerification?.keyId;
  if (attKeyId && attestationVerification?.signatureValid) {
    for (const vm of vms) {
      if (vm?.publicKeyJwk) {
        const vmKeyId = await computeJwkKeyId(vm.publicKeyJwk);
        if (vmKeyId === attKeyId) {
          keyBoundToAttestation = true;
          break;
        }
      }
    }
  }

  const status = keyBoundToAttestation ? "VERIFIED_KEY_BOUND" : "RESOLVED";
  const reason = keyBoundToAttestation
    ? `Resolved ${doc.id} and verified cryptographic key binding to attestation keyId ${attKeyId}.`
    : `Resolved W3C did:web document (${doc.id}) with ${vms.length} verification method(s).`;

  return {
    derivedDid,
    found: true,
    resolvedFrom,
    validStructure: true,
    keyBoundToAttestation,
    documentId: doc.id,
    verificationMethodsCount: vms.length,
    serviceEndpoints,
    status,
    reason,
  };
}

/**
 * Issues a signed W3C Verifiable Credential (AgenticSecurityAuditCredential) using ECDSA P-256.
 */
export async function issueVerifiableSecurityCredential(
  auditResult,
  issuerDid,
  privateKeyJwk,
  publicKeyJwk,
  keyId = "key-1"
) {
  if (!auditResult?.url) throw new Error("auditResult with url is required.");
  if (!privateKeyJwk || !publicKeyJwk) throw new Error("ECDSA P-256 keypair JWKs are required.");

  const issuedMs = Date.now();
  const issuanceDate = new Date(issuedMs).toISOString();
  const expirationDate = new Date(issuedMs + 30 * 24 * 3600 * 1000).toISOString();
  const subjectId = deriveDidWeb(auditResult.url);

  const unsignedVc = {
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    type: ["VerifiableCredential", "AgenticSecurityAuditCredential"],
    issuer: issuerDid,
    issuanceDate,
    expirationDate,
    credentialSubject: {
      id: subjectId,
      brand: auditResult.brand || "",
      manifestSha256: auditResult.sha256 || "",
      directScore: auditResult.directScore ?? auditResult.score ?? 0,
      effectiveScore: auditResult.effectiveScore ?? auditResult.score ?? 0,
      grade: auditResult.effectiveGrade ?? auditResult.grade ?? "F",
      allInvariantsProven: Boolean(auditResult?.formalVerification?.allProven),
    },
  };

  const privateKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    privateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const encoded = new TextEncoder().encode(canonicalizeAttestationPayload(unsignedVc));
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    privateKey,
    encoded
  );

  return {
    ...unsignedVc,
    proof: {
      type: "EcdsaSecp256r1Signature2019",
      created: issuanceDate,
      proofPurpose: "assertionMethod",
      verificationMethod: `${issuerDid}#${keyId}`,
      jws: toBase64Url(new Uint8Array(sigBuf)),
      publicKeyJwk,
    },
  };
}

/**
 * Verifies a W3C Verifiable Security Credential signed with ECDSA P-256.
 */
export async function verifyVerifiableCredential(vc) {
  if (!vc || typeof vc !== "object" || !vc.proof?.jws || !vc.proof?.publicKeyJwk) {
    return {
      valid: false,
      reason: "Malformed Verifiable Credential (missing proof.jws or proof.publicKeyJwk).",
    };
  }

  try {
    const { proof, ...unsignedVc } = vc;
    const publicKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      proof.publicKeyJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const encoded = new TextEncoder().encode(canonicalizeAttestationPayload(unsignedVc));
    const sigBytes = fromBase64Url(proof.jws);
    const valid = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      publicKey,
      sigBytes,
      encoded
    );
    return {
      valid,
      issuer: vc.issuer,
      subjectId: vc.credentialSubject?.id || null,
      reason: valid
        ? "VC SIGNATURE VERIFIED (ECDSA P-256)"
        : "VC signature invalid (payload or proof was tampered).",
    };
  } catch (err) {
    return {
      valid: false,
      reason: `VC verification error: ${err.message}`,
    };
  }
}
