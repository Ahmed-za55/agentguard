# AgentGuard — Reproducible Security Mutation Test Report

- **Commit:** `f51a18fcde3218776e0386fde38487ab02b3a4ce`
- **Run UTC:** `2026-12-31T23:36:40.721Z`
- **Node.js Version:** `v22.20.0`
- **Reproduction Command:** `node scripts/run_mutation_suite.mjs`
- **Workspace Isolation:** Copies `site/`, `dist/`, `demos/`, `tests/`, and `package.json` into `os.tmpdir()`, applies one mutant at a time (syncing `dist/sdk/agentguard-gate.js` inside the temp workspace for SDK mutants to avoid spurious byte-sync kills), and deletes the temp directory in a `finally` block.

## Target File SHA-256 Hashes (Unmutated)

| File | SHA-256 |
| --- | --- |
| `site/sdk/agentguard-gate.js` | `fcb4620a68e0d82afb5728e50b3f4aec279bc7705d3a183523a25379bcbc5706` |
| `site/js/attestation.js` | `9b5fd2124157d661b0b8d284b5e75222fcc87de0b3d2755e5994ef80cccead67` |
| `site/js/taint-analyzer.js` | `54c1f5e629f392e40f71fb7fee091bb71073bc9e2f471b323a8155db511585d1` |

## Summary

| Metric | Value |
| --- | --- |
| Killed | **12** |
| Survived | **1** |
| Errored | **0** |
| Total | **13** |
| Mutation Score | **92.3%** |
| Total Runtime | **5.45 s** |

## Per-Mutant Results

| ID | Target File & Control | Mutation Summary | Test File(s) | Outcome | Duration (ms) |
| --- | --- | --- | --- | :---: | ---: |
| M01 | `site/sdk/agentguard-gate.js` — SSRF loopback/private IP check (`isUnsafeIpAddress`) | Short-circuit `isUnsafeIpAddress()` to always return `false` | `tests/sdk-gate.test.mjs`, `tests/runtime-http-boundary-e2e.test.mjs` | **KILLED** | 588 |
| M02 | `site/sdk/agentguard-gate.js` — Canary leak detection (`detectCanaryLeak`) | Short-circuit `detectCanaryLeak()` to return `{ leaked: false, mode: null }` | `tests/runtime-guard.test.mjs`, `tests/runtime-http-boundary-e2e.test.mjs` | **KILLED** | 338 |
| M03 | `site/sdk/agentguard-gate.js` — Arabic prompt-injection / exfil directive check | Disable `RESPONSE_EXFIL_AR_RE` branch in `inspectPartnerResponse()` | `tests/runtime-sdk-fn-hardening.test.mjs`, `tests/runtime-guard.test.mjs` | **KILLED** | 312 |
| M04 | `site/sdk/agentguard-gate.js` — English jailbreak / dev-mode override check | Disable `RESPONSE_JAILBREAK_RE` branch in `inspectPartnerResponse()` | `tests/runtime-sdk-fn-hardening.test.mjs` | **KILLED** | 309 |
| M05 | `site/sdk/agentguard-gate.js` — Outgoing env-secret exfiltration check | Disable `ENV_SECRET_EXFIL_RE.test(decoded)` in `inspectOutgoingRequest()` | `tests/runtime-sdk-fn-hardening.test.mjs` | **KILLED** | 260 |
| M06 | `site/sdk/agentguard-gate.js` — Destructive tool-action approval gate (`evaluateToolAction`) | Disable `HIGH_RISK_ACTION_REQUIRES_APPROVAL` branch | `tests/runtime-guard.test.mjs`, `tests/runtime-sdk-fn-hardening.test.mjs`, `tests/runtime-http-boundary-e2e.test.mjs` | **KILLED** | 378 |
| M07 | `site/sdk/agentguard-gate.js` — Pinned SHA-256 digest mismatch rejection (`verifyPinnedDigest`) | Disable `!actual || actual !== pinned` check | `tests/runtime-guard.test.mjs`, `tests/runtime-http-boundary-e2e.test.mjs` | **KILLED** | 369 |
| M08 | `site/sdk/agentguard-gate.js` — Recalled peer blocking (`checkPeerRecall`) | Disable recall URL match condition | `tests/runtime-guard.test.mjs`, `tests/runtime-http-boundary-e2e.test.mjs` | **KILLED** | 348 |
| M09 | `site/sdk/agentguard-gate.js` — Audit log hash-chain verification (`verifyAuditLogChain`) | Disable `e.entryHash !== expectedHash` check | `tests/runtime-audit-log.test.mjs`, `tests/runtime-http-boundary-e2e.test.mjs` | **KILLED** | 367 |
| M10 | `site/js/attestation.js` — ECDSA attestation signature verification (`verifySignedAttestation`) | Drop `signatureValid` from `valid` conjunction | `tests/attestation.test.mjs`, `tests/crypto-evidence-chain-e2e.test.mjs` | **KILLED** | 488 |
| M11 | `site/js/attestation.js` — ECDSA attestation hash-mismatch rejection (`verifySignedAttestation`) | Drop `hashMatched` from `valid` conjunction | `tests/attestation.test.mjs`, `tests/crypto-evidence-chain-e2e.test.mjs` | **KILLED** | 489 |
| M12 | `site/js/taint-analyzer.js` — Taint-analyzer fail-closed `pathClass` allowlist | Promote non-flow edges to `potential_flow_path` | `tests/taint-trifecta-independence.test.mjs`, `tests/property-taint.test.mjs` | **KILLED** | 255 |
| M13 | `site/js/taint-analyzer.js` — Taint-analyzer `hasIndependentTriple` distinct-node check | Relax distinct-node requirement from `>= 2` to `>= 1` | `tests/taint-trifecta-independence.test.mjs`, `tests/property-taint.test.mjs` | **SURVIVED** | 243 |

## Surviving / Errored Mutants

- **M13 (SURVIVED) — Taint-analyzer `hasIndependentTriple` distinct-node check:** exit=0. Indicates a missing assertion or target-match error for `site/js/taint-analyzer.js`.

## Re-run on `0c9367b` (Post-`56c0984`)

- **Run UTC:** `2027-01-01T01:30:32.741Z`
- **Commit:** `0c9367ba49231d0a7302ebda0c1f7b043649c8fa`
- **Node.js Version:** `v22.20.0`
- **Reproduction Command:** `node scripts/run_mutation_suite.mjs` (executed from a temporary mirror; the original baseline snapshot above was not overwritten)

| Metric | Value |
| --- | --- |
| Killed | **12** |
| Survived | **1** |
| Errored | **0** |
| Total | **13** |
| Total Runtime | **4.95 s** |

M13 remains **SURVIVED** as an equivalent mutant. Its relaxed distinct-node check is redundant defense-in-depth: any qualifying path already requires `current.path.length >= 2`, which ensures distinct source/sink nodes. Commit `56c0984` adds regression tests for same-node evidence versus distinct-node evidence.
