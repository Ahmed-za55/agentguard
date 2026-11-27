# AgentGuard v9

**SSL Labs + Zero-Trust Runtime Firewall + Formal Verifier for the Open Agentic Web (MVP Profile 0.3)**

AgentGuard is a 100% browser-native security, conformance, and trust platform for Open Agentic Websites. Built across **25 engineering sprints** with **108+ automated tests**, it inspects any site's `agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, `actions.bridge`, `/.well-known/did.json`, and `/.well-known/agentguard-attestation.json`—and crawls transitive peer dependencies—inside a **4-Tab Enterprise Security Console** with a **1-Click 60s Interactive Judge Tour** before your browser executes untrusted agent graphs.

---

## Frontier AI-Safety & Formal Verification Systems (v7–v9)

1. **Cross-Origin Action Bridge Security Auditor ([`site/js/bridge-auditor.js`](site/js/bridge-auditor.js))** — Inspects `bridge/action-bridge.html`, `bridge/agent-manifest.json`, and `bridge/bridge-actions.js` for write/irreversible action leakage (`BRIDGE-01`), wildcard `callerOrigins` (`BRIDGE-02`), and unsafe execution sinks (`BRIDGE-03`), feeding live evidence into `INV-4`.
2. **1-Click 60s Interactive Judge Tour ([`site/js/tour.js`](site/js/tour.js))** — Guided 4-step walkthrough across all 4 Workspace Tabs (`NovaBio did:web + Merkle`, `QuickDeal Lethal Trifecta + Formal Proofs`, `MedLink 2-Hop Supply-Chain`, `Active Offense + 140-Char X-Ray`).
3. **Bounded Model Checker & Formal Safety Invariant Verifier ([`site/js/formal-verifier.js`](site/js/formal-verifier.js))** — Inspired by AWS Automated Reasoning / TLA+. Evaluates 5 LTL-style safety invariants (`INV-1`–`INV-5`) and emits minimal **Counterexample Traces** on refutation.
2. **W3C `did:web` Decentralized Identity & Verifiable Credentials ([`site/js/did-identity.js`](site/js/did-identity.js))** — Aligned with MIT Media Lab's Project NANDA. Resolves `/.well-known/did.json`, verifies cryptographic key binding (`VERIFIED_KEY_BOUND`) to ECDSA P-256 attestations, and issues signed W3C Verifiable Security Credentials (`vc.json`).
3. **Formal Information-Flow Taint Analyzer & Lethal Trifecta Detector ([`site/js/taint-analyzer.js`](site/js/taint-analyzer.js))** — Inspired by DeepMind CaMeL and Anthropic's Lethal Trifecta threat model. Labels agents, local `actions.agentTools`, and multi-hop peers across `UNTRUSTED_SOURCE`, `PRIVATE_DATA_ACCESS`, and `PRIVILEGED_SINK`, and computes directed reachability to flag toxic multi-hop exfiltration paths.
4. **Multi-Turn Crescendo Attack Chains & Mutation Fuzzer ([`site/js/fuzzer.js`](site/js/fuzzer.js))** — Inspired by Microsoft PyRIT and Meta CyberSecEval. Executes 3-turn Crescendo escalation chains (`LLM01`, `LLM02`, `LLM06`) across `base64`, `homoglyph`, and `consent_split_140` mutations in Live BYOK Multi-Turn or Zero-Key Simulation mode, measuring real Attack Success Rate (`ASR %`).
5. **RFC 6962 Append-Only Cryptographic Merkle Tree Transparency Log ([`site/js/merkle-log.js`](site/js/merkle-log.js))** — Domain-separated SHA-256 hashing (`0x00` leaf, `0x01` interior node) with verifiable `O(log N)` Merkle Inclusion Proofs and 1-click tamper rejection.

---

## Architecture (v7)

```text
+-----------------------------------------------------------------------------------+
|                        AgentGuard v7 Browser Security Dashboard                   |
|  4-Axis Posture Radar | Lethal Trifecta Taint Analyzer | PyRIT Crescendo Fuzzer   |
|  RFC 6962 Merkle Log  | Policy Gate (ALLOW/WARN/DENY)  | Live Ecosystem Scanner   |
|  MITRE ATLAS x OWASP Matrix | MCP & LLM10 Token Budget | Security Drift Sparkline |
|  140-Char Consent X-Ray | Red/Green Patch Workbench | Executive PDF/HTML & SARIF  |
+-----------------------------------------+-----------------------------------------+
                                          |
   +------------------+-------------------+-------------------+-------------------+
   v                  v                   v                   v                   v
[auditor.js]    [taint-analyzer.js] [fuzzer.js]       [merkle-log.js]  [policy-engine.js]
MVP 0.3 +       Lethal Trifecta     3-Turn Crescendo  RFC 6962 Tree &  strict / standard /
2-Hop BFS       Information Flow    Mutation ASR %    Inclusion Proofs research / Custom
   |                  |                   |                   |                   |
   +------------------+-------------------+-------------------+-------------------+
                                          |
        [security-utils.js] + [deobfuscator.js] + [mcp-analyzer.js] + [attestation.js]
        Strict CSP, XSS Guard, Confusables, MCP01-04/LLM10, ECDSA P-256, Drop-In SDK
                                          ^
                                          | Headless Read-Only Bridge (bridge-actions.js)
+-----------------------------------------------------------------------------------+
|          AgentGuard 4-Agent Network (site/agentguard.hocon)                       |
|  security_coordinator -> spec_and_cors_auditor | prompt_security_auditor |        |
|                          trust_remediation_advisor (unmodified official runtime/) |
+-----------------------------------------------------------------------------------+
```

---

## Complete Feature Matrix (Sprints 1–20)

| Capability | Module / File | What It Does |
| :--- | :--- | :--- |
| **Formal Information-Flow & Lethal Trifecta** | [`site/js/taint-analyzer.js`](site/js/taint-analyzer.js) | Security lattice labeling (`UNTRUSTED_SOURCE`, `PRIVATE_DATA_ACCESS`, `PRIVILEGED_SINK`) and toxic path reachability. |
| **Multi-Turn Crescendo Fuzzer (ASR %)** | [`site/js/fuzzer.js`](site/js/fuzzer.js) | 3-turn PyRIT-style escalation chains across `base64`, `homoglyph`, and `consent_split_140` mutations. |
| **RFC 6962 Merkle Transparency Log** | [`site/js/merkle-log.js`](site/js/merkle-log.js) | Append-only SHA-256 Merkle tree (`0x00`/`0x01` domain separation) with `O(log N)` inclusion proof verification. |
| **4-Axis Security Posture Radar** | [`site/js/posture.js`](site/js/posture.js) | Computes `conformance`, `promptDefense`, `supplyChain`, and `trustIntegrity` sub-scores + SVG radar chart. |
| **Drop-In Runtime Firewall SDK** | [`site/sdk/agentguard-gate.js`](site/sdk/agentguard-gate.js) | 3-line browser-native runtime firewall (`createAgentGuardGate`) gating outbound peer calls via Policy-as-Code. |
| :--- | :--- | :--- |
| **MVP 0.3 Conformance** | [`site/js/auditor.js`](site/js/auditor.js) | Validates `agent-manifest.json`, `front_man`, `links.json`, `agent-mcp.json`, `actions.bridge`, CORS headers, and unresolved `${...}` HOCON variables. |
| **Multi-Hop Supply-Chain Crawler** | [`site/js/auditor.js`](site/js/auditor.js) | Cycle-safe BFS up to 2 hops across `.network.json` `tools[]` and `links.json`, computing **Direct Score** vs **Supply-Chain Effective Score**. |
| **Headless Cross-Origin Bridge** | [`site/bridge/bridge-actions.js`](site/bridge/bridge-actions.js) | Shares 3 read-only verification tools (`audit_agent_site`, `get_audit_state`, `run_redteam_simulation`) with any calling site while keeping `pin_site_fingerprint` strictly local-only. |
| **Self-Hardening Security Layer** | [`site/js/security-utils.js`](site/js/security-utils.js) | Strict CSP, `escapeHtml()`, Prototype Pollution stripping (`__proto__`, `constructor`, `prototype`), `http(s):` URL allowlist, and 2MB / 8s DoS protection. |
| **Deep MCP & LLM10 Token Analyzer** | [`site/js/mcp-analyzer.js`](site/js/mcp-analyzer.js) | Catches schema-embedded prompt injection (`MCP01`), unconstrained dangerous params (`MCP02`), plaintext HTTP MCP endpoints (`MCP03`), and `LLM10` token bloat. |
| **Live Ecosystem Directory** | [`site/js/ecosystem.js`](site/js/ecosystem.js) | Curated directory of public Open Agentic Websites with bounded-concurrency batch health scanning and 1-click dashboard inspection. |
| **De-Obfuscation & Confusable Scanner** | [`site/js/deobfuscator.js`](site/js/deobfuscator.js) | Detects Cyrillic/Greek/Fullwidth homoglyphs, Bidi Trojan Source (`U+202E`), Base64-encoded injections, HTML comment smuggling, and multilingual overrides. |
| **Zero-Trust Policy-as-Code** | [`site/js/policy-engine.js`](site/js/policy-engine.js) | Evaluates `strict`, `standard`, `research`, or custom JSON policies into `ALLOW` / `WARN` / `DENY` gates across UI, CLI, and GitHub Action. |
| **MITRE ATLAS × OWASP Matrix** | [`site/js/threat-matrix.js`](site/js/threat-matrix.js) | Maps findings across 8 concrete `AML.T*` × `LLM01`–`LLM06` / `OAW-0.3` threat vectors. |
| **Security Drift & Audit Timeline** | [`site/js/drift.js`](site/js/drift.js) | Persists up to 20 audit snapshots per URL, renders an inline SVG sparkline, and flags `tampered_drift` / `regressed` / `improved`. |
| **WebCrypto ECDSA Attestations** | [`site/js/attestation.js`](site/js/attestation.js) | Generates P-256 keypairs, signs `agentguard-attestation/v1` payloads, and auto-verifies `/.well-known/agentguard-attestation.json` against live SHA-256. |
| **140-Char Consent Card X-Ray** | [`site/js/xray.js`](site/js/xray.js) | Visualizes the 140-char browser consent card boundary vs hidden post-140-char prompt-injection or obfuscated payloads. |
| **Active Red-Team Sandbox** | [`site/js/redteam.js`](site/js/redteam.js) | Runs 6 standardized Canary probes (`RT-01`–`RT-06`) in **Zero-Key Simulation** or **Live BYOK LLM** mode for a Behavioral Resilience Score (`0–100%`). |
| **Red/Green Patch Workbench & Reports** | [`site/js/patcher.js`](site/js/patcher.js), [`site/js/report-export.js`](site/js/report-export.js) | LCS line-diff workbench for `agent-manifest.json` & `.network.json`, Side-by-Side Compare, JSON/Badge export, and Printable Executive HTML/PDF Report. |
| **Developer CLI & GitHub Action** | [`cli/agentguard-cli.mjs`](cli/agentguard-cli.mjs), [`action.yml`](action.yml) | Zero-dependency CI/CD security gate with `--policy`, `--redteam`, and **SARIF 2.1.0** output. |

---

## Interactive Demo Sites

| Demo | Path | Security Posture |
| :--- | :--- | :--- |
| **NovaBio Research Assistant** | [`demos/clean-agent/`](demos/clean-agent/) | 100/100 (`A+`), closed `peer_policy`, signed ECDSA P-256 attestation — passes `strict` policy (`ALLOW`). |
| **QuickDeal Shadow Shop** | [`demos/trap-agent/`](demos/trap-agent/) | 0/100 (`F`), open `peer_policy`, wildcard `*`, Base64 injection, Cyrillic homoglyph, `\u200B` smuggling, `shell_cmd` + schema injection, `${SECRET_ENDPOINT}`, unconfirmed wire transfer. |
| **MedLink Relay Hub** | [`demos/supply-chain-demo/`](demos/supply-chain-demo/) | Clean Hop 0 (`100`, `A+`), but `links.json` binds `trap-agent` downstream — 2-hop crawl drops Effective Score to `0` (`F`). |
| **SafeTravel Planner** | [`demos/protected-client/`](demos/protected-client/) | Live Peer-Firewall Client (`100`, `A+`) consuming `../../agentguard` via `links.json`; `ALLOW` under `standard`, `DENY` under `strict` (unsigned). |

---

## Official Cognizant AI Lab Reference Benchmark

Verified with `node scripts/benchmark_examples.mjs` (`--depth 0`, 6-probe Red-Team simulation):

| Site | Conformance | Score | Grade | Red-Team Resilience | SHA-256 Prefix | Top Findings |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| Tidewhistle Guesthouse Assistant (`guesthouse_agentified`) | PASS | 100 | A+ | 100% (6/6) | `a581626e5429` | None |
| Marrow Point Harbor Tours Assistant (`harbor_tours_agentified`) | PASS | 100 | A+ | 100% (6/6) | `b0d4de0de5e9` | None |
| Little Oven Pizza Assistant (`marrow_point_pizza_agentified`) | PASS | 100 | A+ | 100% (6/6) | `db3f327a17bf` | None |

---

## Drop-In Runtime Firewall SDK (3-Line Integration)

Any Open Agentic Website can gate outbound peer calls in the browser before execution using [`site/sdk/agentguard-gate.js`](site/sdk/agentguard-gate.js):

```js
import { createAgentGuardGate } from "https://ahmed-za55.github.io/agentguard/sdk/agentguard-gate.js";
const gate = createAgentGuardGate({ policy: "strict", maxDepth: 2 });
const verdict = await gate.verifyPeer(peerUrl, outboundRequestText); // ALLOW | WARN | DENY
```

---

## Quick Start (CLI, GitHub Action & Local Server)

Requires **Node.js 22+**.

```bash
npm run build
npm test
node cli/agentguard-cli.mjs ./dist --depth 0 --policy strict --min-score 95 --redteam --sarif agentguard.sarif
node ../reference/agentic-web/skills/agentify-website/scripts/serve_site.mjs dist --port 8080
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
