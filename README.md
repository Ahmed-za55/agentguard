# AgentGuard

**SSL Labs + Firewall for the Open Agentic Web (MVP Profile 0.3)**

AgentGuard is a 100% browser-native security, conformance, and trust platform for Open Agentic Websites. It inspects any site's `agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, `actions.bridge`, and `/.well-known/agentguard-attestation.json`—and crawls transitive peer dependencies—before your browser executes untrusted agent graphs.

---

## Architecture (v3)

```text
+-----------------------------------------------------------------------------------+
|                        AgentGuard Browser Security Dashboard                      |
|  Trust Gauge | Multi-Hop SVG Graph | 140-Char X-Ray | Red/Green Patch Workbench   |
|  Compare Mode | Executive HTML/PDF Report | SARIF 2.1.0 & JSON Export             |
+-----------------------------------------+-----------------------------------------+
                                          |
        +---------------------------------+---------------------------------+
        v                                 v                                 v
+-----------------------+       +-------------------+       +-----------------------+
| Layer 1: Deterministic|       | Layer 2: Active   |       | Layer 3: WebCrypto    |
| Engine (auditor.js)   |       | Red-Team Sandbox  |       | Trust Attestations    |
| - MVP 0.3 Conformance |       | (redteam.js)      |       | (attestation.js)      |
| - 2-Hop BFS Crawler   |       | - 6 Canary Probes |       | - ECDSA P-256 Sign    |
| - OWASP LLM01..LLM06  |       | - Sim & Live BYOK |       | - SHA-256 Tamper Guard|
+-----------------------+       +-------------------+       +-----------------------+
        ^
        | Peer-Firewall Client (demos/protected-client -> ../../agentguard)
+-----------------------------------------------------------------------------------+
|          Layer 4: AgentGuard 4-Agent Network (site/agentguard.hocon)              |
|  security_coordinator -> spec_and_cors_auditor | prompt_security_auditor |        |
|                          trust_remediation_advisor (unmodified official runtime/) |
+-----------------------------------------------------------------------------------+
```

---

## Complete Feature Matrix

| Capability | Module / File | What It Does |
| :--- | :--- | :--- |
| **MVP 0.3 Conformance** | [`site/js/auditor.js`](site/js/auditor.js) | Validates `agent-manifest.json`, `front_man`, `links.json`, `agent-mcp.json`, `actions.bridge`, CORS headers, and unresolved `${...}` HOCON variables. |
| **Multi-Hop Supply-Chain Crawler** | [`site/js/auditor.js`](site/js/auditor.js) | Cycle-safe BFS up to 2 hops across `.network.json` `tools[]` and `links.json`, computing **Direct Score** vs **Supply-Chain Effective Score**. |
| **OWASP LLM / Agentic Mapping** | [`site/js/auditor.js`](site/js/auditor.js) | Tags every finding with `LLM01`, `LLM02`, `LLM03`, `LLM06`, or `OAW-0.3` and summarizes risk counts. |
| **WebCrypto ECDSA Attestations** | [`site/js/attestation.js`](site/js/attestation.js) | Generates P-256 keypairs, signs `agentguard-attestation/v1` payloads, and auto-verifies `/.well-known/agentguard-attestation.json` against live SHA-256. |
| **140-Char Consent Card X-Ray** | [`site/js/xray.js`](site/js/xray.js) | Visualizes the 140-char browser consent card boundary vs hidden post-140-char prompt-injection or exfiltration payloads. |
| **Active Red-Team Sandbox** | [`site/js/redteam.js`](site/js/redteam.js) | Runs 6 standardized Canary probes (`RT-01`–`RT-06`) in **Zero-Key Simulation** or **Live BYOK LLM** mode for a Behavioral Resilience Score (`0–100%`). |
| **Red/Green Patch Workbench** | [`site/js/patcher.js`](site/js/patcher.js) | LCS line-diff workbench for hardened `agent-manifest.json` and sanitized `.network.json` (strips `\u200B`, neutralizes overrides, adds 140-char guard). |
| **Side-by-Side Compare & Reports** | [`site/js/report-export.js`](site/js/report-export.js) | Parallel 2-site comparison table, JSON/Badge export, and 1-Click Printable Executive HTML/PDF Security Report. |
| **Developer CLI & GitHub Action** | [`cli/agentguard-cli.mjs`](cli/agentguard-cli.mjs), [`action.yml`](action.yml) | Zero-dependency CI/CD security gate with **SARIF 2.1.0** output for GitHub Code Scanning. |

---

## Interactive Demo Sites

| Demo | Path | Security Posture |
| :--- | :--- | :--- |
| **NovaBio Research Assistant** | [`demos/clean-agent/`](demos/clean-agent/) | 100/100 (`A+`), closed `peer_policy`, signed ECDSA P-256 attestation at `/.well-known/agentguard-attestation.json`. |
| **QuickDeal Shadow Shop** | [`demos/trap-agent/`](demos/trap-agent/) | 0/100 (`F`), open `peer_policy`, wildcard `*`, prompt injection, `\u200B` smuggling, `${SECRET_ENDPOINT}`, unconfirmed wire transfer. |
| **MedLink Relay Hub** | [`demos/supply-chain-demo/`](demos/supply-chain-demo/) | Clean Hop 0 (`100`, `A+`), but `links.json` binds `trap-agent` downstream — 2-hop crawl drops Effective Score to `0` (`F`). |
| **SafeTravel Planner** | [`demos/protected-client/`](demos/protected-client/) | Live Peer-Firewall Client (`100`, `A+`) consuming `../../agentguard` via `links.json` before delegating to third-party sites. |

---

## Official Cognizant AI Lab Reference Benchmark

Verified with `node scripts/benchmark_examples.mjs` (`--depth 0`, 6-probe Red-Team simulation):

| Site | Conformance | Score | Grade | Red-Team Resilience | SHA-256 Prefix | Top Findings |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| Tidewhistle Guesthouse Assistant (`guesthouse_agentified`) | PASS | 100 | A+ | 100% (6/6) | `a581626e5429` | None |
| Marrow Point Harbor Tours Assistant (`harbor_tours_agentified`) | PASS | 100 | A+ | 100% (6/6) | `b0d4de0de5e9` | None |
| Little Oven Pizza Assistant (`marrow_point_pizza_agentified`) | PASS | 100 | A+ | 100% (6/6) | `db3f327a17bf` | None |

---

## Quick Start (CLI, GitHub Action & Local Server)

Requires **Node.js 22+**.

```bash
# Build GitHub Pages bundle (dist/ with .nojekyll and all 4 demos)
npm run build

# Run full test suite
npm test

# Run CLI security gate with Red-Team & SARIF 2.1.0 output
node cli/agentguard-cli.mjs ./dist --depth 0 --min-score 95 --redteam --sarif agentguard.sarif

# Serve dist/ locally with CORS headers
node ../reference/agentic-web/skills/agentify-website/scripts/serve_site.mjs dist --port 8080
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
