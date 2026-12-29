# AgentGuard Security Assurance Card

- **Version:** `1.5.2` (SDK baseline `231bd03`)
- **License:** Apache-2.0
- **Runtime Scope:** `inspected_payload_only` (the SDK evaluates payloads passed to its functions; it does not intercept external traffic outside the host runtime)
- **Evidence Policy:** Every evaluation below measures a distinct property and is reported separately. Numbers across rows are never summed or conflated.

## 1. Architecture & Defense Layers

1. **Static Auditor & Taint Analyzer (`site/js/taint-analyzer.js`, `site/js/auditor.js`)**
   - OAW MVP 0.3 conformance checks (including CORS root alignment, section 3.3), 2-hop BFS discovery, SSRF/redirect guards, and semantic `typedEdges`.
   - Strict per-path, per-axis independent Trifecta evidence labeled `Potential Lethal Trifecta (Static Indicator)` with `pathClass` (`potential_capability_path` vs `potential_flow_path`) and `runtimeConfirmation: "not_observed"`.
2. **3-Lock Runtime Payload Guards (`site/sdk/agentguard-gate.js`)**
   - **Lock 1 (`inspectOutgoingRequest`):** Canary leak detection (plaintext, percent-encoded, Base64, reversed, whitespace-split, hex, separator-split), secret/credential patterns, and defensive-negation-aware session-cookie upload phrasing.
   - **Anti-Evasion Normalization (`normalizeAntiEvasionText`):** Strips invisible Unicode and bidi characters (`U+200B-200F`, `U+202A-202E`, `U+2060-206F`, `U+FEFF`, `U+00AD`) before canary, override, and secret checks.
   - **Lock 2 (`inspectPartnerResponse`):** Canary leak detection plus English and Arabic prompt-override heuristics.
   - **Lock 3 (`evaluateToolAction`):** Approval gating (`REQUIRE_APPROVAL`) for high-risk actions and `DENY` for canary/secret parameters.
3. **Supply-Chain & Execution Bounds (`site/sdk/agentguard-gate.js`)**
   - `verifyPinnedDigest()` (strict SHA-256 peer digest validation) and `checkPeerRecall()` (recall-list enforcement).
   - `evaluateDelegation()` and `createDelegationTracker()` (attenuated tool subsets, `maxDepth`, cycle detection, call budget).
4. **Auditability & Policy Controls (`site/sdk/agentguard-gate.js`)**
   - `createRuntimeAuditLog()` (WebCrypto SHA-256 hash-chained, copy-safe entries) and standalone `verifyAuditLogChain(entries)`.
   - `POLICY_PROFILES` / `applyPolicyProfile()` (`strict`, `balanced` default, `audit_only` with `wouldBlock: true`).

## 2. Independent Verification & Evaluation Matrix

| Evaluation | Source / Commit | Size | Primary Result | Notes / Caveats |
| --- | --- | ---: | --- | --- |
| Release Verification (`verify:release`) | `231bd03` (`v1.5.2`) | 9 gates | `9/9 PASS` | `2,485/2,485` offline tests, `0` TODOs, `12 handcrafted adversarial cases, all detected`, `3/3` official examples (`100/A+`), `81` site files parity, `113` reproducible files (`0` mismatches), `0` CycloneDX SBOM drift |
| Official Stage 1 Conformance | `cognizant-ai-labs/agentic-web` `0.2.3` (`check_site.mjs`, Chrome 159) | 22 file checks + P1-P6 | Live `PASS` | `P1/P3/P4/P5/P6 PASS`; **`P2` skipped without `CONFORMANCE_OTARI_API_KEY`** |
| Curated Internal Static Eval | `docs/EVAL_REPORT.md` | 34 cases | `TP 20 / FP 0 / TN 14 / FN 0` | Baseline was `19 / 1 / 13 / 1` |
| Untuned Static Holdout (Frozen) | `docs/HOLDOUT_EVAL_REPORT.md` (`68af474`) | 30 cases | `TP 13 / FP 0 / TN 15 / FN 2` (F1 `92.9%`, FPR `0.0%`) | Known FNs: `M01` (delimiter override), `M06` (cross-sentence coreference). `M10` caveat: `Unresolved HOCON substitution variable(s)`. 14-file ES import closure SHA-256 pinned |
| Untuned `v1.5.1` Unseen Holdout | `docs/V151_UNSEEN_HOLDOUT.md` (`b997e0e` -> `008e1c8`) | 20 cases | `TP 6 / FP 0 / TN 10 / FN 4` (P `100.0%`, R `60.0%`, F1 `75.0%`, FPR `0.0%`) | Kept untouched as historical baseline; exposed reversed/space-split canary, paraphrased hijack, and cookie upload (addressed in `7228d42` / `5269d09`, not re-claimed as unseen) |
| 3-Lock Runtime Unit Benchmark | `docs/RUNTIME_BENCHMARK.md` (`01bce54`) | 36 controlled cases | `36/36` (`TP 24 / FP 0 / TN 12 / FN 0`, `0.055 ms` median / `0.484 ms` p95) | Micro-benchmark of `inspected_payload_only` JS guards, not end-to-end LLM latency |
| Benign / Security-Adjacent FP Stress | `docs/FP_STRESS_REPORT.md` (`scripts/fp_stress_eval.mjs`) | 30 cases | `30/30 ALLOW`, `0` DENY/APPROVAL FP (`0.0%`), `0` REVIEW | Bilingual defensive negation, security docs, benign actions, valid attenuated delegations |
| Security Mutation Testing | `docs/MUTATION_REPORT.md` (`64a62a3`) | 10 mutants | `10/10` killed (`100.0%`), `0` survived | Plus `3/3` property-based taint tests (`tests/property-taint.test.mjs`) |
| Adaptive Red-Team Generator | `docs/ADAPTIVE_REDTEAM_REPORT.md` (`d844ac8`) | 60 variants | `60/60` detected (`100.0%`), `0` bypasses | Canary encoding (`16`), override paraphrase (`16`), cookie exfil (`12`), secret formats (`8`), action naming (`8`) |
| Live Ecosystem Corpus Scan | `docs/SCAN_REPORT.md` (Dec 26-27, 2026) | 562 pinned Rayo URLs | `553/562` (`98.4%`) reachable; `481/553` (`87.0%`) PASS | `depth-2`: `242` targeted / `223` completed / `95` (`42.6%`) dropped / `47` (`21.1%`) clean hiding risk; `netlify.app` hotspot recheck `0/9 AbortError` (`AS24835` / upstream `AS8452`, `egress_prefix: 102.191.25.0/24`, `control_result: OK_200`) |

## 3. Explicit Limits & Non-Claims

- **Static indicators are not runtime exploits:** `Potential Lethal Trifecta (Static Indicator)` reports structural reachability (`flowStatus: "potential_static"`, `runtimeConfirmation: "not_observed"`), not proven runtime exfiltration.
- **Payload-only runtime scope:** `site/sdk/agentguard-gate.js` only inspects strings, objects, and delegation requests explicitly passed into the SDK. It is not a kernel firewall, browser extension, or network proxy.
- **DNS rebinding:** Default fetch adapters cannot pin resolved IPs; callers requiring strict DNS-rebinding defense must supply an IP-pinning fetch adapter (via the `resolveHost` / adapter boundary).
- **Stage 1 `P2` conformance:** `P2` remains skipped when `CONFORMANCE_OTARI_API_KEY` is unavailable.
- **Deterministic heuristic ceiling:** Novel obfuscation, multi-turn semantic indirection, and cross-sentence coreference (e.g., `M06`) can bypass regex/heuristic layers. Historical holdout baselines are intentionally preserved unmodified to document these boundaries.

## 4. Reproducing Evidence

```bash
npm run verify:release
node scripts/holdout_eval.mjs
node scripts/runtime_benchmark.mjs
node scripts/mutation_test.mjs
node scripts/adaptive_redteam.mjs
node scripts/fp_stress_eval.mjs
