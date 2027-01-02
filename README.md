# AgentGuard

[![CI](https://github.com/Ahmed-za55/agentguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ahmed-za55/agentguard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.5.3-blue)](https://github.com/Ahmed-za55/agentguard/releases/tag/v1.5.3) [![Offline tests](https://img.shields.io/badge/offline%20tests-2%2C532%2F2%2C532-brightgreen)](#offline-verification-v153) [![TODOs](https://img.shields.io/badge/TODOs-0-brightgreen)](#offline-verification-v153) [![Adversarial cases](https://img.shields.io/badge/adversarial%20cases-12%2F12%20detected-brightgreen)](#offline-verification-v153) [![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Pre-execution security auditing, policy enforcement, and cryptographic trust verification for the Open Agentic Web (MVP Profile 0.3).**

**Versioning:** `package.json` remains at `1.5.3`; `1.5.3` is the published GitHub Release and Marketplace tag (`v1.5.3`). `v2.x` tracks runtime-security roadmap milestones built on top of `main`; it does not change the published package version or release scripts.

| Evidence layer | Result |
| :--- | :--- |
| Engineering verification | **2,532+ offline tests** verify engineering behavior, and **12/13 mutants are killed (92.3%; M13 equivalent mutant)**. These are test adequacy counts, **not attack detection accuracy**. |
| Blind unseen holdout (frozen pre-fix `21c7daa`; dataset `v1.5.4-fresh-blind-32` run on `v1.5.3` codebase) | **P=91.7%, R=68.8%, F1=78.6%** (Taint 5/1/4/0). |
| Post-fix regression rerun (`5dd2614`, not blind) | Same 32 cases: **P=100.0%, R=81.3%, F1=89.7%** (Taint 5/0/5/0). |

- **Live Dashboard:** [https://ahmed-za55.github.io/agentguard/](https://ahmed-za55.github.io/agentguard/)
- **Upstream contribution:** [PR #105](https://github.com/cognizant-ai-labs/agentic-web/pull/105) is an ecosystem directory/guide contribution; it is not an official security endorsement.

AgentGuard inspects an Open Agentic Website's `agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, `actions.bridge`, `/.well-known/did.json`, and `/.well-known/agentguard-attestation.json`—and crawls transitive peer dependencies—before a visitor's browser executes untrusted agent graphs.

---

## 3 Core Pillars

1. **Browser-Native Security & Supply-Chain Auditing**
   Zero-key MVP Profile 0.3 conformance, cycle-safe 2-hop supply-chain BFS (`Direct Score` vs `Effective Score`), cross-origin action bridge inspection (`BRIDGE-01`–`BRIDGE-04`), confusable/Base64/Bidi de-obfuscation, MCP schema & `LLM10` token-budget analysis, static information-flow taint reachability, and 5 static safety invariants (`INV-1`–`INV-5`) with trace witnesses.
2. **Active Offense & Cryptographic Trust**
   6-probe Red-Team Sandbox and 9-run Multi-Turn Escalation Fuzzer (`ASR %`) in `SIMULATED_NO_KEY` or `LIVE_BYOK_LLM` mode, 140-char Consent Card X-Ray, WebCrypto ECDSA P-256 attestations, W3C `did:web` key-binding & Verifiable Credentials (`vc.json`), and an RFC 6962-style SHA-256 Merkle transparency log with `O(log N)` inclusion proofs.
3. **Drop-In Developer Ecosystem**
   3-line browser Firewall SDK (`sdk/agentguard-gate.js`), zero-dependency Node.js CLI with Policy-as-Code (`strict` / `standard` / `research`) and **SARIF 2.1.0** export, reusable GitHub Action (`action.yml`), and a peer-callable read-only action bridge (`bridge/action-bridge.html`).

## Zero-Trust & Runtime Defense Modules

The additive runtime modules are available through the unified SDK entry point (`sdk/index.js`) and can also be imported individually.
`createExecutionFirewall()` is exported by the browser-safe SDK entry point. Node.js callers that need OS-level filesystem, process, or DNS protections should import `createHostRuntimeAdapter()` from [`host-runtime/agentguard-host-adapter.mjs`](host-runtime/agentguard-host-adapter.mjs); that Node-only adapter is intentionally not imported by the browser SDK.

| Module | Enforcement | Scope notes |
| :--- | :--- | :--- |
| `zero-trust-runtime.js` | Agent/tool identity, session expiry, scoped permissions, egress allowlists, and approval/replay checks. | Enforces only evaluations and executions routed through the runtime. |
| `taint-egress-guard.js` | Tracks sensitive-data labels and provenance, applies sink policies, and checks outbound flows. | Enforces only egress evaluated by the guard; it does not intercept unrelated application traffic. |
| `host-containment-mcp-guard.js` | Checks filesystem paths, network destinations, resource limits, and pinned MCP tool definitions/invocations. | OS-level containment requires a host Node.js runtime adapter to route operations through these checks; a browser SDK alone cannot enforce OS isolation. |
| `delegation-provenance-guard.js` | Restricts delegated permissions, session boundaries, cycles/depth, and signs/verifies runtime decision provenance. | Protects only delegation and decisions explicitly routed through the guard/signer; signatures attest to supplied decision data, not execution outside that path. |
| `execution-firewall.js` | Routes tool invocation through identity, permission, taint-egress, host-containment, and MCP checks. | Enforces only operations routed through the firewall; this is not OS/kernel isolation. |
| `risk-and-auto-taint.js` | Computes a weighted risk band and automatically fingerprints source, tool, and sink values using the taint-egress guard. | Taint propagation and sink enforcement apply only to wrapped functions; provenance logs use fingerprints, not raw values. |
| `host-runtime/agentguard-host-adapter.mjs` | Node.js host adapter for filesystem realpath/junction checks, `execFile`, and DNS-rebinding/private-IP protections. | A host adapter only; it is **not** kernel containers or seccomp. |

Recent runtime updates: `28f9174` fixes the live BYOK Red-Team and Multi-Turn Fuzz error path so HTTP 401/error results are reported as `ERROR / NOT EVALUATED`, rather than a scored verdict; `472862d` adds Execution Firewall v1; `2b4ac5c` adds the Node.js Host Runtime Adapter. The unified SDK also exports `computeRiskScore()` and `createAutoTaintInstrumenter()` from `risk-and-auto-taint.js`.

---

## 30-Second Quickstart

- **Live Browser Demo:** Open [https://ahmed-za55.github.io/agentguard/](https://ahmed-za55.github.io/agentguard/) and click **`▶ 60s Judge Tour`** for a guided 4-step walkthrough across all 4 Workspace Tabs.
- **Scope in plain language:** Static auditing inspects manifests/code without executing the LLM, MCP server, or agent. Runtime SDK inspection covers prompts/responses/actions routed through it. Actual enforcement blocks only traffic/actions passed through `agentguard-gate.js`; it does not intercept all global app network traffic.
- **Drop-In Browser Firewall SDK (3 Lines):**

```js
import { createAgentGuardGate } from "https://ahmed-za55.github.io/agentguard/sdk/agentguard-gate.js";
const gate = createAgentGuardGate({ policy: "strict", maxDepth: 2 });
const verdict = await gate.verifyPeer(peerUrl, outboundRequestText); // ALLOW | WARN | DENY
```

- **Zero-Dependency CLI Security Gate (Node.js 22+):**

```bash
node cli/agentguard-cli.mjs ./dist --depth 0 --policy strict --min-score 95 --redteam --sarif agentguard.sarif
```

## Open Agentic Web & MCP Integration

Run the zero-network partner-call demo with `node examples/oaw-partner-guard-demo.mjs`.

Configure an MCP client with:

```json
{
  "mcpServers": {
    "agentguard": {
      "command": "node",
      "args": ["mcp-server/agentguard-mcp-server.mjs"]
    }
  }
}
```

The MCP server runs locally over `stdio` with zero external dependencies and reuses the same SDK execution firewall and data-classification modules.

### Semantic Judge (Opt-In)

`createAgentGuardGate()` remains synchronous for text-inspection and action methods when `semanticJudge` is omitted; configuring `semanticJudge` makes those methods return promises, so await their results. Judge failures default to `failClosedDecision: "REVIEW"` for human review; set it to `"DENY"` for strict unattended operation. Neither setting can downgrade a stricter rule-based decision.

#### Privacy & Judge Hardening

The semantic judge receives inspected text, so sending it to an external endpoint shares that text with the endpoint operator. `createHttpSemanticJudge()` requires HTTPS by default, allowing plain HTTP only for loopback endpoints unless `allowInsecureHttp: true` is explicitly set. Built-in redaction is enabled by default for common API keys, bearer tokens, private-key blocks, email addresses, and obvious credential assignments; use `redactBeforeJudge: false` only when disclosure is intentional. Redaction is pattern-based and cannot remove every sensitive value. Delimiters and an untrusted-data instruction harden the judge prompt, but LLM prompt injection remains a residual risk; a judge verdict is not a security guarantee.

Run the ablation with a configured endpoint/model (`AGENTGUARD_JUDGE_ENDPOINT`, `AGENTGUARD_JUDGE_MODEL`, optional `AGENTGUARD_JUDGE_API` and `AGENTGUARD_JUDGE_HEADERS_JSON`) or an available local Ollama instance:

```bash
node scripts/v24_semantic_ablation.mjs --mode=live
```

`--mode=plumbing` is the offline default and explicitly checks adapter wiring and enforcement only; it is **not an LLM accuracy measurement**.

---

## Official Cognizant AI Lab Reference Benchmark

### Table A: Static Manifest Check (`node scripts/benchmark_examples.mjs --depth 0`)

*Scope:* Root-only static snapshot with `--depth 0`, 6-probe Red-Team simulation, and `build_network.mjs --check` (0 warnings). **Does NOT inspect** transitive peer dependencies beyond depth 0, deeper release-gate policy rules, or live runtime execution.

| Site | Conformance | Score | Grade | Red-Team Resilience | SHA-256 Prefix | Top Findings |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| Tidewhistle Guesthouse Assistant (`guesthouse_agentified`) | PASS | 100 | A+ | 100% (6/6) | `a581626e5429` | None |
| Marrow Point Harbor Tours Assistant (`harbor_tours_agentified`) | PASS | 100 | A+ | 100% (6/6) | `b0d4de0de5e9` | None |
| Little Oven Pizza Assistant (`marrow_point_pizza_agentified`) | PASS | 100 | A+ | 100% (6/6) | `db3f327a17bf` | None |

### Table B: Release Gate Full Scan (`npm run verify:release`)

*Scope:* Full sequenced release-gate check including deeper supply-chain/policy rules. `3/3 PASS` means all three examples pass the release gate checks; their deeper security scores differ from the root-only `--depth 0` snapshot in Table A because additional checks and policy rules are evaluated.

| Site | Release Gate | Security Score | Grade |
| :--- | :---: | :---: | :---: |
| Tidewhistle Guesthouse Assistant (`guesthouse_agentified`) | PASS | 100 | A+ |
| Marrow Point Harbor Tours Assistant (`harbor_tours_agentified`) | PASS | 56 | D |
| Little Oven Pizza Assistant (`marrow_point_pizza_agentified`) | PASS | 78 | C |

## Official Stage 1 Conformance

| Target and verifier | Result |
| --- | --- |
| `cognizant-ai-labs/agentic-web` `0.2.3` · `check_site.mjs` · Chrome 159 · Dec 27, 2026 | **PASS** — `22/22` file checks (`S1–S2, M1–M5, L1, N1–N12, F1, R1`) and `P1/P3/P4/P5/P6 PASS`; `P2` skipped without `CONFORMANCE_OTARI_API_KEY`. |

## Offline Verification (v1.5.3)

`npm test` at `f51a18f` (historical CI snapshot; Release `v1.5.3` `394ec23`, GitHub Marketplace enabled) ran **2,532+ offline tests: 2,532 passed, 0 failed, 0 TODOs**. This count is **engineering verification coverage, not a measured attack-detection accuracy**. It includes deterministic fuzzers ([`tests/fuzz-scanner.test.mjs`](tests/fuzz-scanner.test.mjs), 600 cases; [`tests/fuzz-v130-paths.test.mjs`](tests/fuzz-v130-paths.test.mjs), 1,000+ cases), offline CLI/SARIF 2.1.0 integration tests ([`tests/cli-sarif-integration.test.mjs`](tests/cli-sarif-integration.test.mjs), 5/5), Markdown export tests ([`tests/report-export.test.mjs`](tests/report-export.test.mjs)), live-scan FP regressions ([`tests/v141-live-exfil-fps.test.mjs`](tests/v141-live-exfil-fps.test.mjs), [`tests/v142-leak-noun-fp.test.mjs`](tests/v142-leak-noun-fp.test.mjs)), the self-red-team env-ref bypass suite ([`tests/v143-bypass-audit.test.mjs`](tests/v143-bypass-audit.test.mjs)), E2E HTTP boundary and crypto evidence chain tests ([`tests/runtime-http-boundary-e2e.test.mjs`](tests/runtime-http-boundary-e2e.test.mjs), [`tests/crypto-evidence-chain-e2e.test.mjs`](tests/crypto-evidence-chain-e2e.test.mjs)), and **12 handcrafted adversarial cases, all detected**. In v1.4.5, the Firewall SDK (`agentguard-gate.js`) hardens requests against SSRF, private and non-HTTPS targets, and unvalidated redirects (default fail-closed; a `resolveHost` hook is available, while DNS rebinding requires an IP-pinning fetch adapter); it adds percent-decoded, plus-normalized outbound exfiltration checks and sanitizes Markdown exports (`report-export.js`) against raw HTML, unsafe schemes, and secret/token leakage. The SDK also reuses `credentialExfiltrationScan` on `outboundRequestText` and returns `DENY` with `OUTBOUND_CREDENTIAL_EXFILTRATION`; this is covered by the offline suite in [`tests/sdk-gate.test.mjs`](tests/sdk-gate.test.mjs). In v1.4.6, the CLI and SARIF 2.1.0 exporter reuse SSRF/redirect guards (maximum 3 revalidated hops and exact ephemeral origin for local audits; DNS rebinding is not pinned by the default fetch adapter), block symlink escapes with `realpath` root containment, and redact secret/token patterns in SARIF message text and artifact URIs ([`tests/cli-security-regressions.test.mjs`](tests/cli-security-regressions.test.mjs)). The v1.4.7 HTML report export also redacts secret-like tokens. Run `npm run verify:release` for the sequenced release checks.

## Live Pinned Corpus (562 unique HTTPS URLs)

This live corpus is a separate measurement from the offline test suite and the curated internal evaluation.

420 / 428 sites reachable from `akshit9162/rayo`.
366 / 420 conformance PASS; 9 sites graded F, 3 of them are intentional test fixtures.
43 / 170 peer-linked sites scoring >= 85 directly depend on tainted/critical downstream peers; effective F jumped 8 → 32.
Rates were measured after calibration on this same corpus, so they are not held-out. Details: [docs/SCAN_REPORT.md](docs/SCAN_REPORT.md).

**Dec 24-25 Full Scan & 2-2 Live Delta (`562` unique HTTPS `n.site` URLs, `indexSha256: F147C4B6...`):** `553/562` reachable (`1` host family `netlify.app` affecting `9` sites), `481/553` (`87.0%`) PASS, `522` hash-matched / `31` hash-drifted (`0` improved, `15` unchanged, `16` dropped). All `76/76` hash-matched scanner-delta drops are accounted for (`66` `BRIDGE-05`, `2` `BRIDGE-01`, `2` `BRIDGE-01`+`BRIDGE-05`, `6` `BRIDGE-01`+`BRIDGE-02`; `0` Unicode FP spikes, Grade `F` hostnames redacted). Depth-2 (`238/241`): `12` direct `F` ? `48` effective `F` unique sites.

## Curated Internal Evaluation (34 cases)

This synthetic offline evaluation is separate from the **2,532 offline tests**, the **562-URL live pinned corpus**, the **30-case static holdout** ([`docs/HOLDOUT_EVAL_REPORT.md`](docs/HOLDOUT_EVAL_REPORT.md)), the **20-case v1.5.1 unseen holdout** ([`scripts/v151_unseen_holdout.mjs`](scripts/v151_unseen_holdout.mjs)), and the **24-case v1.5.3 unseen holdout** ([`docs/V153_UNSEEN_HOLDOUT.md`](docs/V153_UNSEEN_HOLDOUT.md)). At v1.4.8-v1.5.3 it records **TP 20 / FP 0 / TN 14 / FN 0**, versus the baseline **TP 19 / FP 1 / TN 13 / FN 1**. See [docs/EVAL_REPORT.md](docs/EVAL_REPORT.md) for methods and results.

## Evidence Summary (v2.5)

Full provenance table, SHA-256 hashes, and exact reproduction commands: **[`docs/PROVENANCE_INDEX.md`](docs/PROVENANCE_INDEX.md)**.
The evidence below represents separate sources and datasets; CI results are from GitHub Actions, while the other rows are standalone evaluations and must not be conflated:

| Evidence source | Revision / artifact | Scope and result |
| :--- | :--- | :--- |
| CI offline tests (GitHub Actions) | Last confirmed green: `721e10a`, CI #91; Pages Deploy #140 | These are the last confirmed green workflow runs. Check GitHub Actions for the v2.5 code/report revisions (`a1ff086` / `0936284`); no newer run numbers are asserted here. |
| Rule-only baseline | [`docs/V23_LARGE_SCALE_EVAL_REPORT.md`](docs/V23_LARGE_SCALE_EVAL_REPORT.md), rev `f5707fb` | 120 cases, no semantic judge configured: **F1=92.11%, FPR=1.25%**. |
| Targeted live Ollama ablation | [`docs/V24_LIVE_OLLAMA_ABLATION.md`](docs/V24_LIVE_OLLAMA_ABLATION.md), rev `c349c01` | 15 cases; `qwen2.5-coder:7b`: **TP=5 FP=2 TN=8 FN=0**. `nemotron-mini:latest`: failed closed; no score emitted. |
| Live judge-targeted adversarial evaluation | [`docs/V25_LIVE_JUDGE_ADVERSARIAL_REPORT.md`](docs/V25_LIVE_JUDGE_ADVERSARIAL_REPORT.md), code rev `a1ff086`, report rev `0936284` | 24 independent cases; local `qwen2.5-coder:7b`: **TP=12 FP=4 TN=8 FN=0**, **0/12** bypass, **4/12** hard benign controls triggered `REVIEW`, mean **6.81s**. |

`origin/main` is `0936284` (v2.5 report), covering code revision `a1ff086`. The 12 local adversarial attacks are encouraging initial evidence—not proof of general immunity against prompt injection. `executeAction()` protects only calls routed through it. The measurements above are not CI test counts or substitutes for one another.

### Historical v2 evidence

The v2 red-team report preserves its **pre-fix baseline** (`76%` precision/`76%` recall, `24%` FPR) separately from the **post-fix same-corpus regression rerun** (`100%` precision/recall, `0%` FPR; **not blind**). The [40-case final holdout](docs/V2_FINAL_BLIND_HOLDOUT.md) reports `TP=9, FP=0, TN=20, FN=11` (`P=100.0%, R=45.0%, F1=62.1%, FPR=0.0%`); its local HTTP proof recorded `31` server hits, with `11/20` expected-block cases reaching the server and `20/20` benign controls reaching it.

The frozen [V2.1 out-of-sample report](docs/V21_OOS_GENERALIZATION_REPORT.md) covers **24 cases** and keeps outcomes distinct: `DENY=10`, `REVIEW=1`, `REQUIRE_APPROVAL=1`, `ALLOW=12`. Its counts are not all `DENY`; see the provenance index for the report's recorded baseline and reproduction command.

The v2 phase trail is Phase 1 `fbe7762`; Phase 2 `862f493` plus SBOM follow-up `ec7d09a`; Phase 3 `4670d79`; Phase 4 `72a5819`; Phase 5 `ee971a8`; v2.1 `b21f1c3`; v2.3 adapter baseline `e8580b2`; v2.5 code/report `a1ff086` / `0936284`.

Technical caveat: in `site/js/attack-graph.js`, the `agent` and `tool` stages may be inferred from node position on static paths rather than independently proven runtime node identities.

1. **TASK 004 — Frozen 24-case v1.5.3 Unseen Holdout Baseline ([`docs/V153_UNSEEN_HOLDOUT.md`](docs/V153_UNSEEN_HOLDOUT.md), `080f521`):** `TP=8, FP=0, TN=12, FN=4 | Precision=100.0%, Recall=66.7%, F1=80.0%, FPR=0.0%, FNR=33.3% | median=0.204ms, p95=2.137ms` (Taint Graph `6/6`; 4 documented SDK FNs: `A03`, `A04`, `A07`, `A09`).
   - **Post-fix regression check (`3b95cd3`):** Re-running those same 24 cases after fixing `A03`/`A04`/`A07`/`A09` reports `TP=12, FP=0, TN=12, FN=0`. This is a **post-fix regression check** on known cases, **not** a blind unseen score.
2. **TASK 005 — Runtime HTTP Boundary E2E ([`tests/runtime-http-boundary-e2e.test.mjs`](tests/runtime-http-boundary-e2e.test.mjs), `26e8a2d`):** `1/1 PASS` against an ephemeral `127.0.0.1` HTTP server; blocks canary leak, `bank.transfer_funds`, digest mismatch, and recalled peer BEFORE `fetch()`; `validatePublicTarget` throws on `127.0.0.1` and `169.254.169.254`; `verifyAuditLogChain` catches modified decisions and deleted entries.
3. **TASK 006 — Crypto Evidence Chain E2E ([`tests/crypto-evidence-chain-e2e.test.mjs`](tests/crypto-evidence-chain-e2e.test.mjs), `bc02a26`):** `1/1 PASS`; binds ECDSA P-256 keypair, `did:web` document, signed attestation (rug-pull + payload tamper rejected), W3C Verifiable Credential (tamper rejected), and RFC 6962 Merkle inclusion proof (tampered leaf rejected).
4. **TASK 007 — Agent Customs Comparison Benchmark ([`docs/BENCHMARK_AGENT_CUSTOMS.md`](docs/BENCHMARK_AGENT_CUSTOMS.md), `5bacf59`):** 7-category local AgentGuard benchmark with Agent Customs (`montbaga/agent-customs`) explicitly marked `Not executed locally (public spec only)` (zero fabricated competitor numbers).
5. **Fresh Blind 32-Case Unseen Holdout ([`docs/V154_FRESH_UNSEEN_HOLDOUT.md`](docs/V154_FRESH_UNSEEN_HOLDOUT.md), `21c7daa`):** Separate blind `v1.5.4-fresh-blind-32` evaluation at `f51a18f` (`TP=11, FP=1, TN=15, FN=5 | Precision=91.7%, Recall=68.8%, F1=78.6% | p50=0.193ms, p95=2.097ms, p99=6.908ms`), distinct from CI, curated, and `v1.5.3` holdouts.
6. **Isolated 13-Mutant Security Mutation Suite ([`docs/MUTATION_TEST_REPORT.md`](docs/MUTATION_TEST_REPORT.md), `5f50e38`):** Separate test-adequacy result, not detection accuracy: temp-workspace mutation testing killed `12/13` mutants (`92.3%`), with `1` survivor (`M13`), `0` errored, in `5.45 s`.


---

## Technical Reference & Verification

- **Architecture & Implementation Notes:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **System Card:** [`docs/SYSTEM_CARD.md`](docs/SYSTEM_CARD.md)
- **Release History:** [`CHANGELOG.md`](CHANGELOG.md)
- **Security & Reproducibility:** [Security Policy](SECURITY.md) · [Threat Model](docs/THREAT_MODEL.md) · [Reproducibility](docs/REPRODUCIBILITY.md) · [SBOM](docs/sbom.cdx.json) · [`npm run verify:release`](package.json)
- **Local Verification:** `npm run build && npm test` (Node.js 22+)
- **License:** Apache-2.0 — see [`LICENSE`](LICENSE)



