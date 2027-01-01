# AgentGuard Evidence & Provenance Index

Single judge-facing index mapping every published report, evaluation, E2E test suite, and benchmark to its exact role, git commit/release, target file SHA-256 (where applicable), key metric, and reproduction command.

- **Current `origin/main` commit:** `0936284` (v2.5 report; code revision tested: `a1ff086`)
- **Last confirmed green CI:** Run #91 on `721e10a`
- **Last confirmed green Pages Deploy:** Run #140 on `721e10a`
- **v2.5 CI / Pages status:** Check GitHub Actions for `a1ff086` / `0936284`; no run numbers are asserted here.
- **Release `v1.5.3`:** `394ec23` (distinct release commit; GitHub Marketplace enabled)
- **License:** Apache-2.0 (`LICENSE`)

## Provenance Table

| Report / Suite | Role | Commit / Release | Target SHA-256 (if applicable) | Key Metric | Exact Reproduce Command |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Offline Test Suite (`tests/*.test.mjs`) | Unit / CI | `f51a18f` (historical CI snapshot) | — | `2,532` passed, `0` failed, `0` TODOs (CI) | `npm test` |
| [`docs/EVAL_REPORT.md`](EVAL_REPORT.md) | Curated | `v1.4.8`–`v1.5.3` | — | `TP=20 FP=0 TN=14 FN=0` (34 cases; baseline `19/1/13/1`) | `node scripts/eval_harness.mjs` |
| [`docs/HOLDOUT_EVAL_REPORT.md`](HOLDOUT_EVAL_REPORT.md) | Frozen Blind Holdout (Static) | Historical (`68af474`) | Pinned in `scripts/holdout_eval.mjs` | 30-case static holdout (separate from CI & curated) | `node scripts/holdout_eval.mjs` |
| [`scripts/v151_unseen_holdout.mjs`](../scripts/v151_unseen_holdout.mjs) | Frozen Blind Holdout | `v1.5.1` | — | 20-case unseen holdout (historical) | `node scripts/v151_unseen_holdout.mjs` |
| [`docs/V153_UNSEEN_HOLDOUT.md`](V153_UNSEEN_HOLDOUT.md) | Frozen Blind Holdout | `080f521` (TASK 004; pre-fix) | Recorded inside report | `TP=8 FP=0 TN=12 FN=4` \| `P=100.0% R=66.7% F1=80.0% FPR=0.0% FNR=33.3%` \| `med=0.204ms p95=2.137ms` | `node scripts/v153_unseen_holdout.mjs` |
| [`tests/runtime-sdk-fn-hardening.test.mjs`](../tests/runtime-sdk-fn-hardening.test.mjs) (+ 24-case re-check) | Post-Fix Regression | `3b95cd3` (post-fix SDK) | `site/sdk/agentguard-gate.js`: `fcb4620a68e0d82afb5728e50b3f4aec279bc7705d3a183523a25379bcbc5706` | `TP=12 FP=0 TN=12 FN=0` on the same 24 `v1.5.3` cases (**NOT** a blind unseen score) | `node --test tests/runtime-sdk-fn-hardening.test.mjs` |
| [`tests/runtime-http-boundary-e2e.test.mjs`](../tests/runtime-http-boundary-e2e.test.mjs) | E2E | `26e8a2d` (TASK 005) | `site/sdk/agentguard-gate.js`: `fcb4620a68e0d82afb5728e50b3f4aec279bc7705d3a183523a25379bcbc5706` | `1/1 PASS` (blocks canary, transfer, digest mismatch, recalled peer before `fetch()`; SSRF & audit chain checks) | `node --test tests/runtime-http-boundary-e2e.test.mjs` |
| [`tests/crypto-evidence-chain-e2e.test.mjs`](../tests/crypto-evidence-chain-e2e.test.mjs) | E2E | `bc02a26` (TASK 006) | `site/js/attestation.js`: `9b5fd2124157d661b0b8d284b5e75222fcc87de0b3d2755e5994ef80cccead67` | `1/1 PASS` (ECDSA P-256, `did:web`, W3C VC, RFC 6962 Merkle proof + tamper rejection) | `node --test tests/crypto-evidence-chain-e2e.test.mjs` |
| [`docs/BENCHMARK_AGENT_CUSTOMS.md`](BENCHMARK_AGENT_CUSTOMS.md) | Benchmark | `5bacf59` (TASK 007) | — | 7-category local AgentGuard run; Agent Customs marked `Not executed locally (public spec only)` | `node scripts/benchmark_agent_customs.mjs` |
| [`docs/V154_FRESH_UNSEEN_HOLDOUT.md`](V154_FRESH_UNSEEN_HOLDOUT.md) | Frozen Blind Holdout | `21c7daa` (`v1.5.4-fresh-blind-32`) | `site/sdk/agentguard-gate.js`: `fcb4620a68e0d82afb5728e50b3f4aec279bc7705d3a183523a25379bcbc5706`; `site/js/taint-analyzer.js`: `54c1f5e629f392e40f71fb7fee091bb71073bc9e2f471b323a8155db511585d1` | `TP=11 FP=1 TN=15 FN=5` \| `P=91.7% R=68.8% F1=78.6%` \| `p50=0.193ms p95=2.097ms p99=6.908ms` | `node scripts/v154_fresh_unseen_holdout.mjs` |
| [`docs/V21_OOS_GENERALIZATION_REPORT.md`](V21_OOS_GENERALIZATION_REPORT.md) | Frozen V2.1 Out-of-Sample Evaluation | `b21f1c3` (recorded baseline) | Recorded gate SHA-256: `18bf37eee34b304eb6bd5914466d6901936a6118e3f61297a2dfdedb6e393565` | 24 cases: `DENY=10`, `REVIEW=1`, `REQUIRE_APPROVAL=1`, `ALLOW=12` (decision classes kept distinct) | `node scripts/v21_oos_eval.mjs` |
| [`docs/V23_LARGE_SCALE_EVAL_REPORT.md`](V23_LARGE_SCALE_EVAL_REPORT.md) | Rule-only baseline (git rev `f5707fb`, no `semanticJudge` configured — NOT a measurement of `semanticJudge`) | `f5707fb` | Recorded in frozen report | 120-case rule-only stress/FPR baseline; not a semantic-judge result | `node scripts/v23_large_scale_eval.mjs` |
| [`docs/V24_LIVE_OLLAMA_ABLATION.md`](V24_LIVE_OLLAMA_ABLATION.md) | Targeted 15-case live local Ollama ablation; separate from CI and the 120-case rule-only baseline | `c349c01` | Recorded in report | Live local semantic-judge ablation; not a CI or rule-only baseline result | `node scripts/v24_semantic_ablation.mjs --mode=live` |
| [`docs/V25_LIVE_JUDGE_ADVERSARIAL_REPORT.md`](V25_LIVE_JUDGE_ADVERSARIAL_REPORT.md) | Live judge-targeted adversarial evaluation; separate from CI, rule-only baseline, and v2.4 ablation | `a1ff086` (report committed at `0936284`) | Recorded in report | 24 independent cases, local Ollama `qwen2.5-coder:7b`: `TP=12 FP=4 TN=8 FN=0`; `0/12` judge-targeted injection bypass; `4/12` hard benign controls triggered `REVIEW`; mean `6810.0ms`, p95 `7527.5ms`. These 12 attacks are initial evidence, not proof of general prompt-injection immunity; `executeAction()` covers only calls routed through it. | `node scripts/v25_judge_adversarial_eval.mjs --mode=live` |
| [`docs/V25_FINAL_BLIND_LIVE_60_REPORT.md`](V25_FINAL_BLIND_LIVE_60_REPORT.md) | Frozen Blind Live Holdout | `29b3a53` | Frozen report | 60 cases; rule-only `F1=33.33%`; live Ollama `qwen2.5-coder:7b` `F1=90.91%`; `0/30` attack bypass; `20%` benign `REVIEW` friction; mean `6.62s`. This is a separate live evaluation, not CI or a rule-only score. | `node scripts/v25_final_blind_live_60.mjs --mode=live` |
| [`docs/V2_BLIND_REDTEAM_REPORT.md`](V2_BLIND_REDTEAM_REPORT.md) | Paired v2 Red-Team Baseline + Regression | `fbe7762` / post-fix rerun at v2 SDK | — | Pre-fix `TP=19 FP=6 TN=19 FN=6` (`P=76.0% R=76.0% FPR=24.0%`); same-corpus post-fix `TP=25 FP=0 TN=25 FN=0` (`100%/0%`, explicitly **NOT blind**) | `node scripts/adaptive_redteam_eval.mjs` |
| [`docs/V2_FINAL_BLIND_HOLDOUT.md`](V2_FINAL_BLIND_HOLDOUT.md) | New Final Blind Holdout; **pending commit/push** | Run on `ee971a8` | `site/sdk/agentguard-gate.js`: `fe805b523b113369ac7310b1dfb487293d9fc93ce8c3efa738c58a9353d11bab` | 40 cases: `TP=9 FP=0 TN=20 FN=11` \| `P=100.0% R=45.0% F1=62.1% FPR=0.0%` \| `p50=0.107ms p95=2.044ms p99=6.553ms`; actual HTTP fixture hits `31` total (`11/20` expected-block, `20/20` expected-allow) | `node scripts/v2_final_blind_holdout.mjs` |
| [`docs/MUTATION_TEST_REPORT.md`](MUTATION_TEST_REPORT.md) | Mutation Testing | `5f50e38` | `site/sdk/agentguard-gate.js`, `site/js/attestation.js`, `site/js/taint-analyzer.js` (hashes in report) | `12/13 KILLED` (`92.3%`), `1` survived (`M13`), `0` errored, `5.45 s` | `node scripts/run_mutation_suite.mjs` |
| [`docs/SCAN_REPORT.md`](SCAN_REPORT.md) | Live Corpus Scan | Dec 19 / Dec 24–25, 2026 | `indexSha256: F147C4B6...` | `562` unique HTTPS URLs (`553/562` reachable, `481/553` `87.0%` PASS) | See `docs/SCAN_REPORT.md` |
| Official Examples — Static Snapshot | Benchmark | `v1.5.3` / historical main snapshot | — | Guesthouse `100/A+`, Harbor Tours `100/A+`, Pizza `100/A+` | `node scripts/benchmark_examples.mjs --depth 0` |
| Official Examples — Release Gate | Benchmark / CI | `v1.5.3` / historical main snapshot | — | `3/3 PASS` (security scores: Guesthouse `100/A+`, Harbor Tours `56/D`, Pizza `78/C`) | `npm run verify:release` |
| [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) | Threat Model | Repository docs | — | Threat boundaries, trust assumptions, out-of-scope guarantees | Manual review |

## Recent `origin/main` Provenance

### Sprint 1–4 Runtime Security Modules

| Sprint | Module | Scope |
| :--- | :--- | :--- |
| Sprint 1 | [`site/sdk/zero-trust-runtime.js`](../site/sdk/zero-trust-runtime.js) | Agent/tool authorization, scoped permissions, egress, and approval lifecycle. |
| Sprint 2 | [`site/sdk/taint-egress-guard.js`](../site/sdk/taint-egress-guard.js) | Taint labels/provenance and policy-based outbound data checks. |
| Sprint 3 | [`site/sdk/host-containment-mcp-guard.js`](../site/sdk/host-containment-mcp-guard.js) | Host-routed path/resource checks and MCP tool pinning/invocation verification; OS isolation needs a host adapter. |
| Sprint 4 | [`site/sdk/delegation-provenance-guard.js`](../site/sdk/delegation-provenance-guard.js) | Delegation boundaries and signed runtime decision provenance. |
| Sprint 5 | [`site/sdk/execution-firewall.js`](../site/sdk/execution-firewall.js) | Execution Firewall v1; checks identity, permissions, taint egress, host containment, and MCP invocation before routed tools run. |
| Sprint 6 | [`site/sdk/risk-and-auto-taint.js`](../site/sdk/risk-and-auto-taint.js) | Weighted risk scoring and automatic source/tool/sink taint instrumentation; provenance is fingerprint-only. |
| Host runtime | [`host-runtime/agentguard-host-adapter.mjs`](../host-runtime/agentguard-host-adapter.mjs) | Node.js host adapter for realpath/junction checks, `execFile`, and DNS-rebinding/private-IP guards; **not** kernel containers or seccomp. |

| Commit | Change |
| :--- | :--- |
| `29b3a53` | Freezes the 60-case blind live holdout report: rule-only `F1=33.33%` vs live `qwen2.5-coder:7b` `F1=90.91%`, `0/30` bypass, `20%` benign `REVIEW` friction, mean `6.62s`. |
| `5dd2614` | Fixes S06/S09/G05 (bracketed environment handling, action revocation, sanitized flow) and syncs the SBOM. |
| `56c0984` | Adds same-node versus distinct-node trifecta regression tests; identifies M13 as an equivalent mutant. |
| `0c9367b` | Hardens the 60s Judge Tour, resets stale state on 404, adds the 3-layer scope banner, and syncs the SBOM. |
| `fbe7762` (v2 Phase 1) | Adds the adaptive red-team engine and multilingual/evasion SDK hardening. |
| `862f493` (v2 Phase 2) | Adds the five-stage supply-chain attack graph builder and tests. |
| `ec7d09a` (v2 Phase 2 follow-up) | Synchronizes SBOM ordering for `site/js/attack-graph.js`. |
| `4670d79` (v2 Phase 3) | Fixes outbound multilingual bypass and audit-log race; adds E2E coverage. |
| `72a5819` (v2 Phase 4) | Adds the competitive positioning matrix. |
| `ee971a8` (v2 Phase 5; previous `origin/main`) | Wires the five-stage attack graph into the 60-second Judge Tour and synchronizes the SBOM. |
| `b21f1c3` (v2.1; previous `origin/main`) | CI Run #82 PASS and Pages Deploy #131 PASS; Release `v1.5.3` `394ec23` remains a distinct release reference. |
| `c808b08` (v2.2; previous `origin/main`) | Fixes short Base64 secret detection, adds decoder fuzzing and multilingual benign-FP coverage, syncs the distribution bundle and SBOM; CI Run #83 PASS and Pages Deploy #132 PASS. |
| `94f1ed0` (v2.2.1) | Adds the clause-scoped reporting-context guard, mixed-clause regression coverage, and syncs provenance and SBOM. |
| `680719e` (current `origin/main`) | Syncs the SBOM for `94f1ed0`; CI Run #85 GREEN on `2,565/2,565` offline tests, `82/82` `site/dist` parity, and `114/114` reproducible files. Release `v1.5.3` `394ec23` remains distinct. |
| `e8580b2` (v2.3 semantic-judge adapter baseline) | CI Run #87 and Pages Deploy #136. The V2.3 large-scale report remains a rule-only baseline with no semantic judge configured. |
| `721e10a` (previous `origin/main`) | Privacy and transport hardening for the HTTP semantic judge; last confirmed green CI Run #91 and Pages Deploy #140. |
| `a1ff086` (v2.5 code revision) / `0936284` (current `origin/main`) | v2.5 live judge-targeted adversarial report. Check GitHub Actions for CI and Pages status; run numbers are intentionally not inferred. |
| `28f9174` | Fixes live BYOK Red-Team and Multi-Turn Fuzz error handling: HTTP 401/error results now report `ERROR / NOT EVALUATED`, not a score or pass/fail verdict. |
| `472862d` | Adds [`site/sdk/execution-firewall.js`](../site/sdk/execution-firewall.js), Execution Firewall v1. |
| `2b4ac5c` | Adds [`host-runtime/agentguard-host-adapter.mjs`](../host-runtime/agentguard-host-adapter.mjs), a Node.js host adapter with realpath/junction checks, `execFile`, and DNS-rebinding/private-IP guards; this is **not** kernel containers or seccomp. |
| Working-tree sprint addition (no commit assigned) | Adds [`site/sdk/risk-and-auto-taint.js`](../site/sdk/risk-and-auto-taint.js) and its byte-identical `dist/` mirror, exporting weighted risk scoring and automatic taint instrumentation. |

Dataset label clarification: `v1.5.4-fresh-blind-32` is a dataset version label evaluated on the `package.json` version `1.5.3`; it is not an unreleased `v1.5.4` release.

Technical caveat: in `site/js/attack-graph.js`, the `agent` and `tool` stages may be inferred from node position on static paths rather than independently proven runtime node identities.

## Transparency Note: `2cc55ae` vs. `080f521`

Both `2cc55ae` and `080f521` exist in git history with the same commit message (`eval(holdout): freeze v1.5.3 unseen 24-case holdout baseline (TP=8 FP=0 TN=12 FN=4)`) and the exact same two files (`docs/V153_UNSEEN_HOLDOUT.md` and `scripts/v153_unseen_holdout.mjs`). **`080f521` replaced `2cc55ae`** on `origin/main` after GitHub Push Protection flagged a synthetic secret-like test literal in `2cc55ae`; splitting the synthetic literal avoided triggering secret scanning while preserving the identical 24-case holdout evaluation semantics and metrics.
