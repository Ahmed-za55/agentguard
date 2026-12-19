# AgentGuard

**Pre-execution security auditing, policy enforcement, and cryptographic trust verification for the Open Agentic Web (MVP Profile 0.3).**

- **Live Dashboard:** [https://ahmed-za55.github.io/agentguard/](https://ahmed-za55.github.io/agentguard/)
- **Upstream Recognition:** [![PR #105 Merged](https://img.shields.io/badge/cognizant--ai--labs%2Fagentic--web-PR%20%23105%20Merged-22c55e)](https://github.com/cognizant-ai-labs/agentic-web/pull/105)

AgentGuard inspects an Open Agentic Website's `agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, `actions.bridge`, `/.well-known/did.json`, and `/.well-known/agentguard-attestation.json`—and crawls transitive peer dependencies—before a visitor's browser executes untrusted agent graphs.

---

## 3 Core Pillars

1. **Browser-Native Security & Supply-Chain Auditing**
   Zero-key MVP Profile 0.3 conformance, cycle-safe 2-hop supply-chain BFS (`Direct Score` vs `Effective Score`), cross-origin action bridge inspection (`BRIDGE-01`–`BRIDGE-04`), confusable/Base64/Bidi de-obfuscation, MCP schema & `LLM10` token-budget analysis, static information-flow taint reachability, and 5 static safety invariants (`INV-1`–`INV-5`) with trace witnesses.
2. **Active Offense & Cryptographic Trust**
   6-probe Red-Team Sandbox and 9-run Multi-Turn Escalation Fuzzer (`ASR %`) in `SIMULATED_NO_KEY` or `LIVE_BYOK_LLM` mode, 140-char Consent Card X-Ray, WebCrypto ECDSA P-256 attestations, W3C `did:web` key-binding & Verifiable Credentials (`vc.json`), and an RFC 6962-style SHA-256 Merkle transparency log with `O(log N)` inclusion proofs.
3. **Drop-In Developer Ecosystem**
   3-line browser Firewall SDK (`sdk/agentguard-gate.js`), zero-dependency Node.js CLI with Policy-as-Code (`strict` / `standard` / `research`) and **SARIF 2.1.0** export, reusable GitHub Action (`action.yml`), and a peer-callable read-only action bridge (`bridge/action-bridge.html`).

---

## 30-Second Quickstart

- **Live Browser Demo:** Open [https://ahmed-za55.github.io/agentguard/](https://ahmed-za55.github.io/agentguard/) and click **`▶ 60s Judge Tour`** for a guided 4-step walkthrough across all 4 Workspace Tabs.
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

---

## Official Cognizant AI Lab Reference Benchmark

Verified with `node scripts/benchmark_examples.mjs` (`--depth 0`, 6-probe Red-Team simulation, `build_network.mjs --check` 0 warnings):

| Site | Conformance | Score | Grade | Red-Team Resilience | SHA-256 Prefix | Top Findings |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| Tidewhistle Guesthouse Assistant (`guesthouse_agentified`) | PASS | 100 | A+ | 100% (6/6) | `a581626e5429` | None |
| Marrow Point Harbor Tours Assistant (`harbor_tours_agentified`) | PASS | 100 | A+ | 100% (6/6) | `b0d4de0de5e9` | None |
| Little Oven Pizza Assistant (`marrow_point_pizza_agentified`) | PASS | 100 | A+ | 100% (6/6) | `db3f327a17bf` | None |

## Live 428-Site Ecosystem Scan & Calibration (v1.0.2)

On Dec 19, 2026, AgentGuard passively scanned the public `akshit9162/rayo` `data/index.json` seed corpus. At depth 0, 420 of 428 unique HTTPS sites were reachable; 366/420 (87.1%) passed conformance. Grades were A+ 221, A 64, B 60, C 41, D 25, F 9. There were **zero 0/F results** after calibration; 3 of the remaining F results were intentional test fixtures. Standard policy results were 221 ALLOW, 56 WARN, and 143 DENY.

Version 1.0.2 includes **12 real-world and adversarial calibration fixes**: eight prior fixes for optional `agent-mcp.json` 404 handling, explicit HTTPS peer allowlists, object `manifest.brand` names, defensive `sly_data` detection, BFS `maxPeerHops` depth, HTTP/transfer exfiltration verbs, deduplicated `sample_queries` injection scanning, and read-only LLM06 action prefixes; plus four fixes from the Rayo corpus:

- Clause-aware negation and shared-macro deduplication for LLM01 prompt-override findings.
- Verb-scoped negation and shared-cue deduplication for LLM02, with a short redacted matched-clause snippet in `evidence`.
- Shared token-boundary action classification and read-only prefixes across LLM06 and BRIDGE-01. This removes false positives such as `estimate_pv_payback` and `audit_transfer_quote` while preserving writes such as `reserve_hotel_room` and `issue_public_solar_certificate`, and surfacing real local write actions.
- At most one `LLM01: Missing 140-character consent-card brevity guardrail` finding per site.

Before the four Rayo fixes, 419/428 sites were reachable and 366/419 (87.4%) passed; grades were A+ 234, A 66, B 45, C 35, D 24, F 15, including four false 0/F results from negated `commondefs` rules. Afterward, reachability was 420/428 and conformance remained 366 passing; standard policy shifted from 234 ALLOW / 58 WARN / 127 DENY to 221 ALLOW / 56 WARN / 143 DENY. Newly surfaced local write actions included `reserve_surplus`, `reserve_stock`, `submit_blind_application`, `send_to_cart`, and `submit_local_dsar`.

Across 420 reachable sites, `peer_policy.mode` values were `closed` 381, undefined 13, `open` 10, `allowlist` 6, `consent` 5, and one each of `ask`, `prompt`, `allow-with-consent`, `consent-required`, and `open-read-only`. Leading findings were 58 missing/invalid BRIDGE-04 manifests, 41 missing/invalid `agent-mcp.json` files, 33 optional unpublished `agent-mcp.json` files, 33 open/missing/unsafe peer policies, 32 missing brevity guardrails (one per site), 21 missing/invalid `links.json` files, 6 explicit HTTPS allowlists, and 3 wildcard `callerOrigins: ["*"]` policies paired with write-capable bridge actions.

At depth 2, 174 peer-linked sites were targeted; 170 scans completed and 4 errored or timed out. Direct grades were A+ 60, A 33, B 30, C 25, D 14, F 8; effective grades were A+ 39, A 25, B 34, C 13, D 27, F 32. Standard policy returned 39 ALLOW (22.9%), 40 WARN (23.5%), and 91 DENY (53.5%). Transitive findings appeared on 165/170 sites; 76/170 (44.7%) lost score at depth 2, and 43/170 (25.3%) scored at least 85 directly while downstream peers carried tainted or critical findings. For example, one 100/A+ site fell to 44/F due to a downstream peer with wildcard-origin write actions, two 93/A sites fell to 21/F through 51/D peers, and a deployed production site referenced `http://localhost` as a peer. Some linked test domains use RFC 2606 `.invalid` placeholders and are unreachable/WARN; some test fixtures intentionally break or loop peers.

**Verification:** 119/119 tests pass; the adversarial probe caught 12/12 cases with 0/12 blind spots; build and `git diff --check` are clean.

---

## Technical Reference & Verification

- **Architecture, All 25 Sprints & 119-Test Suite Breakdown:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Release History:** [`CHANGELOG.md`](CHANGELOG.md)
- **Local Verification:** `npm run build && npm test` (Node.js 22+)
- **License:** Apache-2.0 — see [`LICENSE`](LICENSE)
