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

## Live 8-Site Ecosystem Scan & Calibration (v1.0.1)

A passive `--depth 0` scan of 8 public Open Agentic Web deployments found two calibration false positives, fixed in commit `623b097`:

- **worldwideagenticweb.org:** FAIL | 93 (A) | DENY → PASS | 97 (A+) | ALLOW. A missing `agent-mcp.json` (HTTP 404) is informational when `deployment.public_mcp_facade` is explicitly `false`.
- **NandaSeal Trust Studio** ([cocvn157.github.io/nanda-seal](https://cocvn157.github.io/nanda-seal/)): PASS | 78 (C) | DENY (1 critical) → PASS | 93 (A) | DENY (0 critical). Its non-empty HTTPS origin allowlist is now medium severity; `requireClosedPeerPolicy` still requires `closed` under standard and strict policies.

The other six sites passed: Agent Customs (100, A+), Three Numbers Assistant (100, A+), Deadline Desk Assistant (100, A+), Shutdown Clerk (93, A), Plainly Assistant (93, A), and Agent Atlas (93, A).

---

## Technical Reference & Verification

- **Architecture, All 25 Sprints & 111-Test Suite Breakdown:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Release History:** [`CHANGELOG.md`](CHANGELOG.md)
- **Local Verification:** `npm run build && npm test` (Node.js 22+)
- **License:** Apache-2.0 — see [`LICENSE`](LICENSE)
