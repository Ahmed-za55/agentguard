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

## Live 19-Site Ecosystem Scan & Calibration (v1.0.2)

Waves 1–3 passively scanned (`--depth 0`) 19 reachable public Open Agentic Web deployments. Results: **10/19 A+ (97–100), 7/19 A (93), 1/19 B (86), and 1/19 D (64).** Four live-site findings led to calibration fixes:

1. **Optional MCP facade:** `public_mcp_facade: false` plus `agent-mcp.json` HTTP 404 is informational. `worldwideagenticweb.org` moved from 93 (A), FAIL to 97 (A+), PASS.
2. **Explicit peer allowlist:** A non-empty HTTPS `peer_policy.mode: "allowlist"` is medium rather than critical. NandaSeal moved from 78 (C), 1 critical to 93 (A), 0 critical; standard and strict policies still require `closed`.
3. **Object brand display:** Normalizing object-valued `manifest.brand.name` prevents `[object Object]` display on `agentweb.doaipm.com` and `peer-fab.doaipm.com`.
4. **Defensive `sly_data` language:** Clause-aware LLM02 calibration avoids critical findings for defensive and read-only instructions. OpenFab Mesh and ApexFab Open Peer Quoter moved from 71 (C), 1 critical to 93 (A), 0 critical; real exfiltration cues remain critical.

Two genuine issues remained visible: Ask the Source scored 86 (B) with invalid `links.json` and BRIDGE-04; `agentify-page-agentic-hub.vercel.app` scored 64 (D) with missing `peer_policy.mode` (critical), `links.json`, and `agent-mcp.json`. Snipe Shot Studio scored 100 (A+), PASS on a clean re-run.

---

## Technical Reference & Verification

- **Architecture, All 25 Sprints & 112-Test Suite Breakdown:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Release History:** [`CHANGELOG.md`](CHANGELOG.md)
- **Local Verification:** `npm run build && npm test` (Node.js 22+)
- **License:** Apache-2.0 — see [`LICENSE`](LICENSE)
