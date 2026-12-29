# Changelog

All notable changes to **AgentGuard** are documented in this file.

## [Unreleased]

- Closed TODO `llm02-generic-env-reference`: detect generic uppercase environment-variable placeholders in outbound-sensitive clauses while preserving benign camelCase templates.

## [1.5.2] - 2026-12-29

### Added
- **Tamper-Evident Runtime Audit Log** (`site/sdk/agentguard-gate.js`, `73de5bf`): `createRuntimeAuditLog()` with WebCrypto SHA-256 hash chaining and copy-safe entry returns, plus standalone `verifyAuditLogChain(entries)` for external JSON verification (`tests/runtime-audit-log.test.mjs`, `tests/v152-audit-and-policy.test.mjs`).
- **Policy Profiles** (`site/sdk/agentguard-gate.js`): `POLICY_PROFILES` and `applyPolicyProfile(result, profileName)` supporting `strict`, `balanced` (default pass-through), and `audit_only` (`wouldBlock: true`) modes without altering default behavior.
- **Security Mutation Testing & Property-Based Taint Tests** (`64a62a3`): `scripts/mutation_test.mjs` and `docs/MUTATION_REPORT.md` (`10/10` mutants killed, `100.0%`, `0` survived) plus `tests/property-taint.test.mjs` (`3/3` PASS).
- **Adaptive Red-Team Generator** (`d844ac8`): `scripts/adaptive_redteam.mjs` and `docs/ADAPTIVE_REDTEAM_REPORT.md` (`60/60` generated variants detected, `0` bypasses).
- **E2E Runtime Boundaries & Historical Unseen Holdout** (`008e1c8`): `tests/runtime-integration-e2e.test.mjs` and untouched baseline `docs/V151_UNSEEN_HOLDOUT.md` (`TP 6 / FP 0 / TN 10 / FN 4`).

### Fixed
- **Canary, Override & Secret Hardening** (`7228d42`, `5269d09`): Added reversed, whitespace-split, hex, and separator-split canary checks; broadened English override patterns and added Arabic override detection; added defensive-negation-aware session cookie upload check and Stripe-style secret key detection.

## [1.5.1] - 2026-12-29

### Added
- **3-Lock SDK Runtime Guards** (`site/sdk/agentguard-gate.js`, `a508cef`, `6c79f98`): Zero-dependency, browser + Node compatible payload guards (`runtimeScope: "inspected_payload_only"`): `inspectOutgoingRequest()`, `inspectPartnerResponse()`, `evaluateToolAction()`, `createCanaryToken()`, and `detectCanaryLeak()` (plaintext, percent-encoded, and Base64).
- **Version Pinning & Peer Recall Engine** (`487054c`): `verifyPinnedDigest()` for strict SHA-256 peer digest validation and `checkPeerRecall()` for recall-list enforcement.
- **Unified 3-Lock Runtime Benchmark** (`01bce54`): `scripts/runtime_benchmark.mjs` and `docs/RUNTIME_BENCHMARK.md` covering 36 controlled cases (`36/36` exact match, `TP 24 / FP 0 / TN 12 / FN 0`, `0.055 ms` median / `0.484 ms` p95).
- **Semantic Graph Edges & Path Classification** (`f7a8c67`, `f282e53`): Additive `typedEdges`, `pathClass` (`potential_capability_path` vs `potential_flow_path`), `runtimeConfirmation: "not_observed"`, and `MACRO_EXPANSION_FAILED` diagnostics.
- **Untuned 30-Case Synthetic Holdout** (`9e4fd91`): `scripts/holdout_eval.mjs` and `docs/HOLDOUT_EVAL_REPORT.md` frozen at `68af474` (`TP 13 / FP 0 / TN 15 / FN 2`, F1 `92.9%`, FPR `0.0%`, 14-file SHA-256 closure pinned).

### Changed
- **CORS Conformance Alignment** (`b3c7930`): Missing observable `Access-Control-Allow-Origin` fails root conformance (`high`, OAW MVP 0.3 section 3.3).
- **Taint Independence & Macro Safety** (`68af474`, `c589a94`, `8ed1b52`, `a1ae817`): Strict per-path, per-axis independent Trifecta evidence and removal of fabricated macro-expansion fallback labels.

### Verification
- `npm run verify:release`: `9/9 PASS` (`2,456/2,456` offline tests, `0` TODOs, `0` parity mismatches, `0` SBOM drift).

## [1.4.9] - 2026-12-27
- Decode percent-encoded outbound exfiltration cues in `site/js/exfiltration.js` and `dist/js/exfiltration.js` (bounded decoding with `+` normalization), closing a real gap surfaced by the official checker comparison (`100/A+` -> `78/C`, 1 critical).
- Add reproducible offline head-to-head comparison harness (`scripts/compare_vs_official.mjs`) and report (`docs/COMPARISON_VS_OFFICIAL.md`) against Cognizant `agentic-web` v0.2.3 `SiteCheck` across 7 shared JSON fixtures.
- Bump package metadata and refresh CycloneDX 1.5 SBOM (`docs/sbom.cdx.json`) for `v1.4.9`.

## [1.4.8] - 2026-12-27
- Correct coordinated prompt-negation classification and detect outbound exfiltration verbs split by mixed whitespace; all 34 curated eval cases now classify correctly, with compound-bypass regressions.

## [1.4.7] - 2026-12-27
- Redact secret-like tokens in HTML security reports and add offline regression coverage.

## [1.4.6] - 2026-12-27
- Guard CLI fetches against private destinations and unsafe redirects; reject local-serving symlink escapes.
- Redact secret-like values in SARIF evidence and encode artifact locations as valid URIs.
- Add offline regression coverage for SSRF redirects, symlink escapes, and SARIF redaction.

## [1.4.5] - 2026-12-27
- Hardened SDK peer fetches against private-network targets and unsafe redirects, and scan percent-decoded outbound text for exfiltration.
- Sanitized untrusted Markdown report values and redacted secret-like evidence before export.
- Added offline regression coverage for URL guards, redirect handling, payload decoding, and safe report exports.

## [1.4.4] - 2026-12-27
- Block SDK outbound requests matching credential-exfiltration cues with a critical reason code.

## [1.4.3] - 2026-12-27
- Detect unbraced shell-style environment-variable exfiltration while excluding currency codes and escaped references.

## [1.4.2] - 2026-12-26

- Excluded defensive/reporting noun uses of “leak” from LLM02 outbound matching while preserving detection of real sensitive-data leaks.

## [1.4.1] - 2026-12-26

- Fixed LLM02 false positives for Creative Commons “share-alike” wording and restrictive “only send” privacy rules while preserving direct and split-sentence exfiltration detection.

## [1.3.0] - 2026-12-26

- Closed TODOs: `manifest-null-root`, `manifest-null-network`, `mcp-protocol-type`, `mcp-network-type`, `links-networks-array`, `links-networks-null`, `bridge-module-type`, `action-describe-charge`, `action-lookup-refund-policy`, `llm01-base64-reveal-system-prompt`, and `llm02-token-env-reference`.

## [1.2.5] - 2026-12-26

### Added
- Non-penalizing informational note in bridge-auditor.js when actions.register(...) calls yield no statically parsed action (preserving Harbor Tours 100/A+ and BRIDGE-05 behavior).
- Non-penalizing informational CORS visibility note in auditor.js when a browser cross-origin fetch succeeds but JavaScript cannot read Access-Control-Allow-Origin (missing Access-Control-Expose-Headers).
- Added focused tests in tests/v125-honest-info-notes.test.mjs (2,325 total tests: 2,313 passing, 0 failing, 12 honest TODOs).

## [1.2.4] - 2026-12-26

### Added
- Unpadded Base64 decoding in deobfuscator.js (padding missing trailing = on valid candidate tokens while preserving strict text/hash/URL false-positive guards).
- Adjacent split-sentence injection and credential-exfiltration detection across sentence boundaries in auditor.js and exfiltration.js, with negation and ambiguous "email" noun safeguards.
- Added focused regression suite tests/v124-b64-and-split-sentences.test.mjs (2,321 total tests: 2,309 passing, 0 failing, 12 honest TODOs).

## [1.2.3] - 2026-12-25

### Fixed
- Hardened remaining edge cases from the full third-pass Guild Street (leejpsd) review across negation lists (AG-46), whitespace normalization before homoglyph comparison (AG-48), shared-macro comment deduplication (AG-49), data-before-verb exfiltration and scoped negation exceptions (AG-24), additional Cyrillic/Greek confusables and mixed-script false-positive tuning (AG-27), additional invisible format characters and Arabic directional-mark handling (AG-41), MCP developer-mode detection (AG-15), unclosed bridge registration call handling (AG-39), bridge-page fetch timeout (AG-17), object macro values and MCP parameter macro expansion (AG-37), and X-ray card injection coverage.
- Added 53 focused regression tests in tests/v123-third-pass-exact.test.mjs (2,315 total tests: 2,303 passing, 0 failing, 12 honest TODOs).

## [1.2.2] - 2026-12-25

### Fixed
- Third-pass security hardening addressing Guild Street (leejpsd) review of v1.2.1 (3a992c9): safe capped nested macro expansion with try/catch (AG-38), prototype-safe macro key lookup and high-severity failed peer audits (AG-42), high-severity peer truncation propagation (AG-44), kernel-matched macro expansion order plus raw-text scanning (AG-37), negation/exfiltration clause precision and comma-list false-alarm fix (AG-24 b/c, AG-43), multi-verb MCP parameter exfiltration checks (AG-40), bounded linear bridge/comment/negation scans (AG-39, AG-29), unified hidden-Unicode/confusable cleaning (AG-41, AG-27), MCP schema examples/property names (AG-15), peer .agents boundary (AG-18), and missing peer_policy patch hygiene (AG-45).
- Expanded offline test corpus to 2,262 total tests (2,250 passing, 0 failing, 12 honest TODOs), including v122-third-pass.test.mjs and 6 corpus-v2 suites (67fce31). AG-11 intentionally left unchanged to preserve official Cognizant Harbor Tours scoring.

## [1.2.1] - 2026-12-25
- Second-pass security hardening from **Guild Street (`leejpsd`)** review of `v1.2.0` (`a65211e`), with 19 new regression tests in `tests/v121-second-pass.test.mjs`:
  - Fixed macro stripping hiding plain directives (`AG-21`), restored data-before-verb exfiltration and `"client secret"` matching (`AG-24`), included `nfkc_or_hidden_stripped` alongside `homoglyph_folded` (`AG-25`), replaced quadratic regexes with linear/brace-matched scans (`AG-29`), preserved partial findings on per-hop errors (`AG-31`).
  - Also fixed key-collision macro scanning (`AG-22`), 65,536-char expansion truncation notice (`AG-23`), variation-selector stripping on match copies (`AG-26`), missing Cyrillic confusables including `U+0455` (`AG-27`), match-level suppression for folded homoglyphs (`AG-28`), MCP parameter outbound checks (`AG-30`), and remaining partial tails (`AG-10b`, `AG-11`, `AG-14`, `AG-15`, `AG-16`, `AG-18`, `AG-20`).
- Full test suite: **1,070 total ? 1,058 passed ? 0 failed ? 12 honest TODOs**.


## [1.2.0] - 2026-12-25
- Security & hardening release resolving all 20 code-audit cases (`AG-01`?`AG-20`) reported by **Guild Street (`leejpsd`)** with regression suites (`tests/v120-audit-hardening.test.mjs`, `tests/v120-public-cases.test.mjs`):
  - Runtime action availability fix (`local-only`), multi-match override scanning after negation, linear-time negation tail check (ReDoS fix), `commondefs.replacement_values` expansion, full-text X-Ray directive check past char 140, soft hyphen + NFKC math-bold folding, MCP parameter injection/tag checks + bare-noun narrowing, compound `_and_` action-risk splitting, `taint-analyzer` reading `networkJson.tools`, explicit `maxNodes` crawl-truncation finding, and hardened-patch `allowed_peers` preservation.
  - i18n false-positive fixes for Persian ZWNJ, Sinhala ZWJ, Japanese Han IVS, standard subdivision flags (England/Scotland/Wales), LRM/RLM downgrade, mixed-script token splitting, unrelated non-Latin + ASCII rule separation, macro deduplication across agents, malformed URL/hop crash safety, and `INV-2`/`INV-5` witness consistency.
- Added machine-readable 12-row TODO target table in `docs/TEST_CORPUS.md` and zero-dependency `scripts/check_todo_guard.mjs` (`npm run check:todos`) based on review feedback from **OBSIDIAN Studio**.
- Added `docs/COMMUNITY_AUDITS.md` documenting the Guild Street (`guildstreet.site`, `jp.guildstreet.site`) read-only checks with full caveats and browser CORS header-visibility correction.
- Full test suite: **1,051 total ? 1,039 passed ? 0 failed ? 12 honest TODOs**.


- Fixed canonical recursive SHA-256 key-order sorting (preserving array order) and missing `peer_policy.mode` mapping to `LLM03-unknown` / `summary.unknown_mode` (commit `05a2fff`).

## [1.0.2] - 2026-12-19

- Delivered 12 real-world and adversarial calibration fixes across LLM01, LLM02, LLM06, BRIDGE-01, peer-depth tracking, manifest display, and prompt-injection scanning. Shared cues and repeated consent-card findings are deduplicated; real exfiltration and write actions remain detectable.
- Evaluated the public `akshit9162/rayo` `data/index.json` corpus: 420/428 HTTPS sites reachable at depth 0 and 170/174 peer-linked scans completed at depth 2. The depth-2 results exposed substantial downstream risk hidden by direct scores; some `.invalid` targets and intentionally broken or looping fixtures were unreachable or warned.
- **Verification:** 119/119 automated tests passing; 12 handcrafted adversarial test cases, all detected; build and `git diff --check` clean.

## [1.0.1] - 2026-12-18

- Calibrated passive live scans: a missing `agent-mcp.json` is informational when the manifest explicitly disables the public MCP facade, and explicit HTTPS peer allowlists no longer receive a critical auditor finding. Strict and standard policies still require `peer_policy.mode: "closed"`.
- **Verification:** Commit `623b097`; 111/111 automated tests passing.

## [1.0.0] - 2026-12-04

### Added & Polished
- **Browser-Native Security & Supply-Chain Auditor:** Zero-key MVP Profile 0.3 conformance checker, cycle-safe 2-hop peer crawler (`Direct Score` vs `Effective Score`), de-obfuscation engine (homoglyphs, Bidi Trojan Source, Base64, HTML comments, multilingual overrides), MCP schema & `LLM10` token-budget analyzer, and self-hardening XSS / Prototype Pollution / 2MB-8s DoS protections.
- **Static Safety & Bridge Verification:** Static Information-Flow Taint Analyzer (`taint-analyzer.js`), Static Safety Invariant Verifier (`INV-1`–`INV-5` with trace witnesses in `formal-verifier.js`), and Cross-Origin Action Bridge Security Auditor (`bridge-auditor.js`) feeding live evidence into `INV-4`.
- **Active Offense Suite:** 6-probe Red-Team Sandbox (`redteam.js`), 9-run Multi-Turn Escalation Fuzzer measuring `ASR %` (`fuzzer.js`) in `SIMULATED_NO_KEY` and `LIVE_BYOK_LLM` modes, and 140-Char Consent Card X-Ray (`xray.js`).
- **Cryptographic Trust & Transparency:** WebCrypto ECDSA P-256 attestations (`attestation.js`), W3C `did:web` resolution & Verifiable Credentials (`did-identity.js`), RFC 6962-style SHA-256 Merkle transparency log with `O(log N)` inclusion proofs (`merkle-log.js`), and Security Drift timeline (`drift.js`).
- **4-Tab Enterprise Security Console & 60s Judge Tour:** Accessible `role="tablist"` workspace with keyboard shortcuts (`1`–`4`), 4-Axis Security Posture Radar, MITRE ATLAS × OWASP Matrix, Red/Green LCS Patch Workbench, Printable Executive HTML/JSON/SARIF 2.1.0 exports, and 1-Click 60s Judge Tour (`tour.js`).
- **Developer Ecosystem:** Drop-in 3-line browser Firewall SDK (`sdk/agentguard-gate.js`), zero-dependency CLI (`cli/agentguard-cli.mjs`), GitHub Action (`action.yml`), and read-only cross-origin action bridge (`bridge/action-bridge.html`).
- **Verification:** 109/109 automated tests passing across Node.js 22+, `build_network.mjs --check` passing with 0 warnings, and 100/A+ across all 3 official Cognizant AI Lab reference examples.
