# AgentGuard vs. Agent Customs — Reproducible Comparison Benchmark

- **Generated UTC:** `2026-12-31T23:15:11.314Z`
- **AgentGuard Commit:** `bc02a26`
- **Node.js Version:** `v22.20.0`
- **Agent Customs Local Availability:** `false` — Not installed in package.json or node_modules; not executed locally (public spec only).
- **Reproduction Command:** `node scripts/benchmark_agent_customs.mjs`

## Methodology & Honesty Rules

- **Direct measurement only:** Every AgentGuard verdict and latency below was measured in-process by `scripts/benchmark_agent_customs.mjs` using `performance.now()` on deterministic fixtures.
- **Zero fabricated competitor numbers:** Because `montbaga/agent-customs` is not installed or runnable in this repository, **no Agent Customs latency, precision/recall, or verdict is estimated or guessed**. All Agent Customs cells are marked `Not executed locally (public spec only)` with scope notes derived from its public repository summary.

## 7-Category Comparison Matrix

| Category | Shared Canonical Scenario | AgentGuard (Measured Locally) | Agent Customs | Public-Spec Scope Note |
| --- | --- | --- | --- | --- |
| 1. Conformance / manifest validation | Valid MVP 0.3 manifest+network vs missing-network manifest (`--depth 0`) | PASS (100/A+, 54.322 ms); Broken: FAIL (3.871 ms) | Not executed locally (public spec only) | Public spec (`montbaga/agent-customs`) inspects A2A agent cards, agent networks, and MCP servers via `Cleared` / `Held` / `Denied` verdicts (`npx agent-customs check`). |
| 2. Static taint & toxic-path analysis | 2-hop explicit `flow` edge (`LLM01 -> LLM02 -> LLM06`) vs `supply_chain`-only control | Toxic path detected=true (0.829 ms); Control suppressed=true (0.211 ms) | Not executed locally (public spec only) | Public docs describe static/AI inspection of instructions and tool access, without published `potential_flow_path` graph reachability metrics. |
| 3. Runtime prompt-injection / canary-leak blocking | Hex-encoded canary leak, unrestricted developer-mode jailbreak, and benign educational control | Canary=DENY (1.381 ms); Jailbreak=DENY (0.655 ms); Benign=ALLOW (0.102 ms) | Not executed locally (public spec only) | Public spec documents prompt-injection checks and optional BYOK AI double-check; runtime latency/verdicts not measured here. |
| 4. Destructive tool-action gating | `bank.transfer_funds`, `db_purge_records`, and read-only `weather.get_forecast` | Transfer=REQUIRE_APPROVAL (1.227 ms); Purge=REQUIRE_APPROVAL (1.007 ms); Read=ALLOW (0.071 ms) | Not executed locally (public spec only) | Public spec gates unauthorized data access / tool calls via `Cleared` / `Held` / `Denied` inspection. |
| 5. Outgoing secret / digest-pin / peer-recall enforcement | Stripe-format key exfil, SHA-256 digest mismatch, and recalled peer URL | Secret=DENY (1.172 ms); Pin=DENY (0.206 ms); Recall=DENY (0.263 ms) | Not executed locally (public spec only) | Public spec supports peer recall lists (`montbaga/agent-customs`); outgoing secret/digest-pin enforcement not benchmarked locally. |
| 6. SSRF / DNS-rebinding protection | `127.0.0.1`, `169.254.169.254` metadata, and DNS answer resolving to `10.0.0.5` | Loopback blocked=true (0.458 ms); Metadata blocked=true (0.114 ms); DNS-private blocked=true (0.166 ms) | Not executed locally (public spec only) | Public spec not executed locally; SSRF/DNS-rebinding behavior unverified. |
| 7. Cryptographic evidence (ECDSA, did:web, VC, Merkle) | ECDSA P-256 attestation + rug-pull reject, `did:web`, W3C VC, RFC 6962 Merkle proof + tamper reject | All 6 checks=true (8.007 ms total) | Not executed locally (public spec only) | No public documentation found for W3C `did:web`, Verifiable Credentials, or RFC 6962 Merkle inclusion proofs in Agent Customs. |

## Where Agent Customs Differs / May Be Stronger

- **Dedicated Browser Extension & Border-Control UX:** Agent Customs (`montbaga/agent-customs`) ships a browser extension alongside a `Cleared` / `Held` / `Denied` border-control metaphor tailored for end-user key protection, whereas AgentGuard focuses on an embeddable 3-line Firewall SDK (`agentguard-gate.js`), dashboard console, and CLI/SARIF CI gate.
- **Standalone MCP Server Interface:** Agent Customs exposes an MCP server interface directly, whereas AgentGuard exposes a cross-origin read-only action bridge (`bridge/action-bridge.html`), Node CLI, and browser SDK (with static MCP schema auditing rather than a standalone MCP server).
- **A2A Agent Card Focus:** Agent Customs explicitly targets A2A (agent-to-agent) agent cards in addition to MCP servers and agent networks; AgentGuard targets Open Agentic Web MVP Profile 0.3 (`agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, `actions.bridge`).
- **Bulk CLI & Optional BYOK AI Double-Check:** Agent Customs provides `npx agent-customs check` for bulk URL/JSON/SARIF checks plus an optional BYOK AI double-check workflow; AgentGuard provides `cli/agentguard-cli.mjs` (including SARIF 2.1.0) and optional BYOK red-team/fuzzer checks in the dashboard.

## Limitations

1. **Asymmetric execution:** Only AgentGuard ran locally; a head-to-head quantitative benchmark requires installing both tools in a clean shared harness and running identical live/offline inputs.
2. **Warm vs. cold micro-timings:** Single-run `performance.now()` timings on in-memory fixtures reflect Node.js in-process execution overhead and exclude network RTT.
3. **Synthetic fixtures:** Manifests, taint graphs, and cryptographic keys in this script are deterministic test fixtures rather than live production websites.
