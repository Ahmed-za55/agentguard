# Changelog

All notable changes to **AgentGuard** are documented in this file.

## [1.0.2] - 2026-12-18

- Fixed object-valued manifest brand display and calibrated defensive/read-only `sly_data` text in LLM02 while retaining critical findings for real exfiltration cues.
- Summarized the 19-site passive ecosystem scan across Waves 1–3.
- **Verification:** 112/112 automated tests passing.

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
