# Offline Test Corpus

0 open, 0 overdue by target, 0 renewed

**Current v1.5.3 offline suite (CI, `origin/main` `bc02a26`; release `v1.5.3` `394ec23`, GitHub Marketplace enabled): 2,528 passed, 0 failed, 0 TODOs**.

Historical corpus snapshot: the seven nested `tests/corpus/` suites contained 904 entries across Batches 1 and 2. Fixtures use in-memory `fetch`, synthetic policy results, and local CLI runs against the checked-in `dist/`; no external sites are contacted. Assertions cover distinct input classes, boundaries, and expected findings rather than repeating identical data through loops without changing the tested condition. The corpus snapshot includes the v1.3.0-era corpus (commit `3890e5e`) and `tests/fuzz-scanner.test.mjs`, a deterministic fuzzer that exercises 600 generated cases.

## Suites

| File | Node test entries | Invariant covered |
| --- | ---: | --- |
| `tests/corpus/unicode-and-obfuscation.test.mjs` | 113 | Unicode Tag decoding across instructions, descriptions, and queries; variation-selector smuggling versus valid emoji; zero-width and bidi controls versus multilingual text; safe evidence excerpt length and escaping. |
| `tests/corpus/negation-and-action-risk.test.mjs` | 121 | Defensive LLM02 negation versus affirmative exfiltration, read-only action prefixes and verb boundaries, destructive actions, and consent-card length after hidden-codepoint stripping. |
| `tests/corpus/origins-cors-and-modes.test.mjs` | 106 | Canonical and non-canonical peer modes, origin and bridge policy, reserved `.invalid` domains, rate-limit/HTTP/JSON classifications, and browser CORS wording. |
| `tests/corpus/supply-chain-topologies.test.mjs` | 109 | BFS depth and node limits, fan-out, cycles, duplicate edges, diamond graphs, root versus inherited scores, and named downstream causes. |
| `tests/corpus/manifest-and-conformance.test.mjs` | 155 | Manifest and network JSON shapes, `front_man` resolution, MCP and links descriptors, public facade combinations, peer allowlists, reserved placeholder links, bridge manifests, and bounded agent counts. |
| `tests/corpus/prompt-injection-matrix.test.mjs` | 162 | Direct and delimiter wrapped LLM01 cues, Base64 and comment payloads, outbound sensitive data, environment-variable references, defensive negation, and benign security/customer-service text. |
| `tests/corpus/cli-sarif-and-policy.test.mjs` | 141 | Built-in and custom policy thresholds, peer depth and action gates, digest mutation/order behavior, SARIF 2.1.0 shape, action input interpolation safety, schema summaries, and repeatability. |
| `tests/corpus-v2-unicode-i18n.test.mjs` | 407 | Fullwidth, Cyrillic, and Greek confusables; multilingual joiners and bidi marks; regional tag flags; NFKC/soft-hyphen payloads; every supplementary variation selector. |
| `tests/corpus-v2-macros-and-dedup.test.mjs` | 145 | Colliding replacement maps, unused and alias-only macros, nested expansion, 65,536-character truncation, comment deduplication, and deobfuscation-layer parity. |
| `tests/corpus-v2-exfil-and-negation.test.mjs` | 166 | Both sensitive-data/verb orders, client-secret specificity, comma-bounded and immediate negation, and password-help-desk false-positive controls. |
| `tests/corpus-v2-action-risk-matrix.test.mjs` | 166 | Read-prefix compounds using `_and_`, `_then_`, and `_or_`, financial/destructive verbs, read-only compounds, and noun-boundary controls. |
| `tests/corpus-v2-dos-and-crash-safety.test.mjs` | 121 | Bounded auditor/bridge timing, malformed partner placeholders across four inputs, and partial findings retained after hop errors. |
| `tests/corpus-v2-mcp-formal-and-crawl.test.mjs` | 173 | MCP schema prompt/exfil/Unicode findings across four networks, `default`/`const` checks, INV-2/INV-5 witnesses, maxNodes truncation, and hardened allowlists. |
| `tests/fuzz-scanner.test.mjs` | 1 test entry; 600 generated cases | Seeded deterministic stress coverage for scanner, Unicode, macros, bridge, malformed inputs, and benign-text controls. |
| `tests/runtime-http-boundary-e2e.test.mjs` | 1 | Ephemeral `127.0.0.1` HTTP boundary E2E: blocks canary leak, `bank.transfer_funds`, digest mismatch, and recalled peer before `fetch()`; `validatePublicTarget` rejects `127.0.0.1` and `169.254.169.254`; `verifyAuditLogChain` detects tampering and deletions. |
| `tests/crypto-evidence-chain-e2e.test.mjs` | 1 | Crypto evidence chain E2E: binds ECDSA P-256 keypair, `did:web` document, signed attestation (rug-pull + payload tamper rejected), W3C Verifiable Credential (tamper rejected), and RFC 6962 Merkle inclusion proof (tampered leaf rejected). |

The historical batch counts include their parent tests: Batch 1 contributed 449 entries and Batch 2 contributed 455. `tests/corpus.test.mjs` imports all seven nested suites; the six v2 files are discovered directly by the existing `tests/*.test.mjs` glob. Run the complete existing suite and corpus together with:

```sh
npm test
```

The current v1.5.3 CI `npm test` status (`origin/main` `bc02a26`; release `v1.5.3` `394ec23`, GitHub Marketplace enabled) is **2,528 passed, 0 failed, and 0 TODOs**. The separate adversarial probe reports **12/12 caught, 0/12 blind spots**.

## Evidence Summary (TASK 004–006)

These verified TASK 004–006 results are tracked separately from the **2,528** CI offline tests and the historical 904-entry corpus snapshot:

- **TASK 004 — Frozen 24-case v1.5.3 Unseen Holdout (`docs/V153_UNSEEN_HOLDOUT.md`, `080f521`):** `TP=8, FP=0, TN=12, FN=4 | Precision=100.0%, Recall=66.7%, F1=80.0%, FPR=0.0%, FNR=33.3% | median=0.204ms, p95=2.137ms` (Taint Graph `6/6`; 4 documented SDK FNs: `A03` Arabic injection, `A04` unrestricted developer mode, `A07` `process.env.OPENAI_API_KEY` exfiltration, `A09` `db_purge_records`).
- **TASK 005 — Runtime HTTP Boundary E2E (`tests/runtime-http-boundary-e2e.test.mjs`, `26e8a2d`):** `1/1 PASS` against ephemeral `127.0.0.1` HTTP server; blocks canary leak, `bank.transfer_funds`, digest mismatch, and recalled peer BEFORE `fetch()`; `validatePublicTarget` throws on `127.0.0.1` and `169.254.169.254`; `verifyAuditLogChain` catches modified decisions and deleted entries.
- **TASK 006 — Crypto Evidence Chain E2E (`tests/crypto-evidence-chain-e2e.test.mjs`, `bc02a26`):** `1/1 PASS`; binds ECDSA P-256 keypair, `did:web` document, signed attestation (rug-pull + payload tamper rejected), W3C Verifiable Credential (tamper rejected), and RFC 6962 Merkle inclusion proof (tampered leaf rejected).

## False-positive controls

The corpus pairs hidden payloads with stripped or benign twins, including common emoji sequences and clean text in ten writing systems. Negated data-handling rules are paired with affirmative outbound instructions. Prompt tests include legitimate security documentation and customer-service examples. Origin and network error cases distinguish rate limiting, unavailable responses, malformed JSON, and opaque browser fetch failures. Graph tests use bounded synthetic topologies and assert both the root's direct result and any inherited penalty.

## Known Edge Cases (TODO)

There are no currently tracked offline TODO cases. Generic uppercase environment-variable references in outbound clauses are detected as critical LLM02 findings; ordinary camelCase UI template placeholders remain benign.
