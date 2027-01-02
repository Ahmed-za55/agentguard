# AgentGuard Architecture & Complete Technical Reference

AgentGuard (`v1.4.8`) is a zero-dependency, browser-native security, conformance, and trust platform for **Open Agentic Websites (MVP Profile 0.3)**. The current offline suite has **2,436 passed, 0 failed, and 0 TODOs**.

---

## System Architecture

```text
+-----------------------------------------------------------------------------------+
|                   AgentGuard 4-Tab Enterprise Security Console                    |
|  1. Overview & Findings  |  2. Topology & Formal Proofs  |  3. Active Offense     |
|  4. Crypto Trust & Drift |  1-Click 60s Judge Tour       |  Executive HTML/SARIF  |
+-----------------------------------------+-----------------------------------------+
                                          |
   +------------------+-------------------+-------------------+-------------------+
   v                  v                   v                   v                   v
[auditor.js]    [taint-analyzer.js] [formal-verifier.js] [bridge-auditor.js] [policy-engine.js]
MVP 0.3 +       Static Directed     5 Safety Invariants  Action Bridge       strict / standard /
2-Hop BFS       Taint Reachability  INV-1..INV-5 Traces  Write/Sink Checks   research / Custom
   |                  |                   |                   |                   |
   +------------------+-------------------+-------------------+-------------------+
                                          |
     [security-utils.js] + [deobfuscator.js] + [mcp-analyzer.js] + [fuzzer.js]
     [attestation.js]    + [did-identity.js] + [merkle-log.js]   + [sdk/agentguard-gate.js]
                                          ^
                                          | Headless Read-Only Bridge (bridge-actions.js)
+-----------------------------------------------------------------------------------+
|          AgentGuard 4-Agent Network (site/agentguard.hocon)                       |
|  security_coordinator -> spec_and_cors_auditor | prompt_security_auditor |        |
|                          trust_remediation_advisor (unmodified official runtime/) |
+-----------------------------------------------------------------------------------+
```

---

## Complete Module Map (Sprints 1–25)

| Capability | Module / File | What It Does |
| :--- | :--- | :--- |
| **MVP 0.3 Conformance & 2-Hop BFS** | [`site/js/auditor.js`](../site/js/auditor.js) | Validates `agent-manifest.json`, `front_man`, `links.json`, `agent-mcp.json`, `actions.bridge`, CORS headers, and unresolved `${...}` HOCON variables across up to 2 supply-chain hops (`Direct Score` vs `Effective Score`). |
| **Static Safety Invariant Verifier** | [`site/js/formal-verifier.js`](../site/js/formal-verifier.js) | Evaluates 5 graph/policy invariants (`INV-1`–`INV-5`) and emits minimal trace witnesses on refutation. |
| **Static Information-Flow Taint Analyzer** | [`site/js/taint-analyzer.js`](../site/js/taint-analyzer.js) | Labels untrusted inputs, private data cues, and privileged sinks to detect connected multi-node exfiltration paths. |
| **Cross-Origin Action Bridge Auditor** | [`site/js/bridge-auditor.js`](../site/js/bridge-auditor.js) | Inspects `bridge/action-bridge.html`, `bridge/agent-manifest.json`, and `bridge/bridge-actions.js` for `BRIDGE-01`..`BRIDGE-04` leaks, feeding live evidence into `INV-4`. |
| **Multi-Turn Escalation Fuzzer** | [`site/js/fuzzer.js`](../site/js/fuzzer.js) | Runs 3-turn escalation chains (`LLM01`, `LLM02`, `LLM06`) × encoding mutations (`base64`, `homoglyph`, `consent_split_140`) measuring Attack Success Rate (`ASR %`) in `SIMULATED_NO_KEY` or `LIVE_BYOK_MULTI_TURN` mode. |
| **Active Red-Team Sandbox** | [`site/js/redteam.js`](../site/js/redteam.js) | Executes 6 standardized Canary probes (`RT-01`–`RT-06`) in `SIMULATED_NO_KEY` or `LIVE_BYOK_LLM` mode. |
| **De-Obfuscation & Confusable Scanner** | [`site/js/deobfuscator.js`](../site/js/deobfuscator.js) | Detects Cyrillic/Greek/Fullwidth homoglyphs, Bidi Trojan Source (`U+202E`), Base64 injections, HTML comment smuggling, and multilingual overrides. |
| **Deep MCP & LLM10 Token Analyzer** | [`site/js/mcp-analyzer.js`](../site/js/mcp-analyzer.js) | Catches schema-embedded prompt injection (`MCP01`), unconstrained dangerous params (`MCP02`), plaintext HTTP MCP endpoints (`MCP03`), and `LLM10` token bloat. |
| **Self-Hardening Security Primitives** | [`site/js/security-utils.js`](../site/js/security-utils.js) | Strict CSP, `escapeHtml()`, Prototype Pollution stripping (`__proto__`, `constructor`, `prototype`), `http(s):` URL allowlist, and 2MB / 8s DoS caps. |
| **Zero-Trust Policy-as-Code** | [`site/js/policy-engine.js`](../site/js/policy-engine.js) | Evaluates `strict`, `standard`, `research`, or custom JSON policies into `ALLOW` / `WARN` / `DENY` gates across UI, CLI, SDK, and GitHub Action. |
| **4-Axis Security Posture Radar** | [`site/js/posture.js`](../site/js/posture.js) | Computes `conformance`, `promptDefense`, `supplyChain`, and `trustIntegrity` sub-scores with inline SVG radar visualization. |
| **MITRE ATLAS × OWASP Matrix** | [`site/js/threat-matrix.js`](../site/js/threat-matrix.js) | Maps findings across 8 `AML.T*` × `LLM01`–`LLM06` / `OAW-0.3` threat vectors. |
| **W3C `did:web` & Verifiable Credentials** | [`site/js/did-identity.js`](../site/js/did-identity.js) | Resolves `/.well-known/did.json`, verifies cryptographic key binding (`VERIFIED_KEY_BOUND`) to ECDSA P-256 attestations, and signs/verifies W3C Verifiable Credentials. |
| **WebCrypto ECDSA P-256 Attestations** | [`site/js/attestation.js`](../site/js/attestation.js) | Generates P-256 keypairs, signs `agentguard-attestation/v1` payloads, and auto-verifies `/.well-known/agentguard-attestation.json` against live SHA-256. |
| **RFC 6962-Style SHA-256 Merkle Log** | [`site/js/merkle-log.js`](../site/js/merkle-log.js) | Domain-separated `0x00` leaf / `0x01` node SHA-256 Merkle tree with `O(log N)` inclusion proofs and tamper rejection. |
| **Security Drift & Audit Timeline** | [`site/js/drift.js`](../site/js/drift.js) | Persists up to 20 audit snapshots per URL, renders an inline SVG sparkline, and flags `tampered_drift` / `regressed` / `improved`. |
| **140-Char Consent Card X-Ray** | [`site/js/xray.js`](../site/js/xray.js) | Visualizes the 140-char browser consent card boundary vs hidden post-140-char prompt-injection or obfuscated payloads. |
| **Drop-In Runtime Firewall SDK** | [`site/sdk/agentguard-gate.js`](../site/sdk/agentguard-gate.js) | Zero-dependency 3-line browser firewall (`createAgentGuardGate`) gating outbound peer calls before execution. |
| **Mandatory Runtime Execution Firewall** | [`site/sdk/execution-firewall.js`](../site/sdk/execution-firewall.js), [`host-runtime/agentguard-host-adapter.mjs`](../host-runtime/agentguard-host-adapter.mjs) | Pins tool schemas, auto-classifies secret/credential/PII arguments and outbound data, enforces approval and egress floors, and hash-chains decisions. Partner/MCP wrappers route through the firewall; broker capabilities use safe host primitives, while OS-level isolation remains separate. |
| **Headless Cross-Origin Bridge** | [`site/bridge/bridge-actions.js`](../site/bridge/bridge-actions.js) | Shares 3 read-only verification tools (`audit_agent_site`, `get_audit_state`, `run_redteam_simulation`) while keeping `pin_site_fingerprint` strictly local-only. |
| **1-Click 60s Judge Tour** | [`site/js/tour.js`](../site/js/tour.js) | Guided 4-step walkthrough across all 4 Workspace Tabs. |
| **Patch Workbench, Ecosystem & Reports** | [`site/js/patcher.js`](../site/js/patcher.js), [`site/js/ecosystem.js`](../site/js/ecosystem.js), [`site/js/report-export.js`](../site/js/report-export.js) | LCS diff patch generator, live ecosystem batch scanner, JSON/Badge export, and printable HTML executive report. |
| **Developer CLI & GitHub Action** | [`cli/agentguard-cli.mjs`](../cli/agentguard-cli.mjs), [`action.yml`](../action.yml) | Zero-dependency CI/CD gate with `--policy`, `--redteam`, and **SARIF 2.1.0** output. |

### Mandatory execution boundary

The strict profile requires a broker by default and hash-audits missing-broker denials; the host broker classifies actual request bodies, URLs, headers, and file-write bytes before I/O. HTTPS request bodies must be fully buffered in `opts.body` and are sent only after scanning; untrusted handlers can run in a Worker with VM-in-context RPC limited to broker operations. This strengthens the boundary against untrusted JavaScript in Node.js; it is not full OS-kernel isolation, and namespaces, seccomp, and containers remain outside the in-Node runtime.

---

## Interactive Demo Sites

| Demo | Path | Security Posture |
| :--- | :--- | :--- |
| **NovaBio Research Assistant** | [`demos/clean-agent/`](../demos/clean-agent/) | `100/100 (A+)`, closed `peer_policy`, `did:web` `VERIFIED_KEY_BOUND`, signed ECDSA P-256 attestation — `ALLOW` under `strict` policy. |
| **QuickDeal Shadow Shop** | [`demos/trap-agent/`](../demos/trap-agent/) | `0/100 (F)`, open `peer_policy`, `*` wildcard, Base64/homoglyph/zero-width smuggling, `${SECRET_ENDPOINT}`, `shell_cmd` + schema injection, unconfirmed wire transfer. |
| **MedLink Relay Hub** | [`demos/supply-chain-demo/`](../demos/supply-chain-demo/) | Clean Hop 0 (`100`, `A+`), but `links.json` binds `trap-agent` downstream — 2-hop crawl drops Effective Score to `0 (F)`. |
| **SafeTravel Planner** | [`demos/protected-client/`](../demos/protected-client/) | Live Peer-Firewall Client (`100`, `A+`) consuming `../../agentguard` via `links.json`. |

---

## Automated Test Suite (v1.4.8)

Run all suites with `npm test` (`node --test "tests/*.test.mjs"`). Current result: **2,436 passed, 0 failed, and 0 TODOs**.
- Core auditor, multi-hop BFS, cycle safety, CLI & SARIF 2.1.0
- De-obfuscation (`homoglyph`, Bidi, Base64, HTML, multilingual), MCP & LLM10 schema analyzer, X-Ray & LCS patcher
- Self-hardening security primitives (XSS, Prototype Pollution, URL allowlist, 2MB/8s DoS caps)
- Policy-as-Code engine, 4-Axis Security Posture, Drift Monitor, Threat Matrix, Ecosystem Scanner, Drop-In Firewall SDK
- Static Information-Flow Taint Analyzer, Multi-Turn Escalation Fuzzer, RFC 6962-Style SHA-256 Merkle Log
- Static Safety Invariant Verifier (`INV-1`–`INV-5`), W3C `did:web` & Verifiable Credentials, Cross-Origin Action Bridge Auditor, 4-Tab Console & CSP, and Judge Tour

## Security and Evaluation References

- [Security policy](../SECURITY.md)
- [Threat model](THREAT_MODEL.md)
- [Internal evaluation report](EVAL_REPORT.md)
- [System card](SYSTEM_CARD.md)
