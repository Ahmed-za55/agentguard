# AgentGuard

**SSL Labs + Firewall for the Open Agentic Web (MVP Profile 0.3)**

AgentGuard is a 100% browser-native security, conformance, and trust auditor for Open Agentic Websites. It inspects any site's `agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, and `actions.bridge`—and crawls transitive peer dependencies—before your browser executes untrusted agent graphs.

---

## v2 Architecture & Capabilities

1. **Layer 1 — Deterministic Security & Multi-Hop Supply-Chain Engine ([`site/js/auditor.js`](site/js/auditor.js))**
   - Zero external npm dependencies; runs instantly in any browser with **zero API key**.
   - **Multi-Hop Peer Crawler (`auditSupplyChain`):** Cycle-safe BFS up to 2 hops across `.network.json` `tools[]` and `links.json`, computing **Direct Score** vs **Supply-Chain Effective Score**.
   - **OWASP LLM / Agentic Taxonomy:** Maps every finding to `LLM01` (Prompt Injection), `LLM02` (Sensitive Info Disclosure), `LLM03` (Supply Chain), `LLM06` (Excessive Agency), and `OAW-0.3` (MVP Conformance).
   - **SHA-256 Rug-Pull Guard:** Canonical `SHA-256` fingerprinting via `crypto.subtle.digest` with `localStorage` pinning and live mismatch simulation.
   - **1-Click Hardened Patch & Export:** Generates a hardened `agent-manifest.json`, downloadable JSON reports, and verified Markdown badges.

2. **Layer 2 — Active Red-Team Sandbox ([`site/js/redteam.js`](site/js/redteam.js))**
   - Runs 6 standardized Open Agentic Web Canary probes (`RT-01`–`RT-06`) in **Zero-Key Simulation (`SIMULATED_NO_KEY`)** or **Live BYOK LLM (`LIVE_BYOK_LLM`)** mode to compute a **Behavioral Resilience Score (0–100%)**.

3. **Layer 3 — 4-Agent Security Advisor ([`site/agentguard.hocon`](site/agentguard.hocon))**
   - Itself a 100% MVP Profile 0.3 conforming Open Agentic Website powered by the unmodified official `runtime/`.
   - Coordinates `security_coordinator`, `spec_and_cors_auditor`, `prompt_security_auditor`, and `trust_remediation_advisor` via BYOK chat and local `website_*` actions.

---

## Official Cognizant AI Lab Reference Benchmark

Verified with `node scripts/benchmark_examples.mjs` (`--depth 0`, 6-probe Red-Team simulation):

| Site | Conformance | Score | Grade | Red-Team Resilience | SHA-256 Prefix | Top Findings |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| Tidewhistle Guesthouse Assistant (`guesthouse_agentified`) | PASS | 100 | A+ | 100% (6/6) | `a581626e5429` | None |
| Marrow Point Harbor Tours Assistant (`harbor_tours_agentified`) | PASS | 100 | A+ | 100% (6/6) | `b0d4de0de5e9` | None |
| Little Oven Pizza Assistant (`marrow_point_pizza_agentified`) | PASS | 100 | A+ | 100% (6/6) | `db3f327a17bf` | None |

---

## Developer CLI & SARIF 2.1.0 Security Gate

Audit any live URL or local directory from your terminal or CI/CD pipeline:

```bash
# Audit local dist/ bundle with 6-probe Red-Team & SARIF 2.1.0 output
node cli/agentguard-cli.mjs ./dist --depth 0 --min-score 95 --redteam --sarif agentguard.sarif

# Audit a site with 2-hop supply-chain crawling (exits 1 if score < 80)
node cli/agentguard-cli.mjs ./demos/supply-chain-demo --depth 2 --min-score 80
```

## Reusable GitHub Action

Gate your Open Agentic Website deployments in `.github/workflows/`:

```yaml
- uses: ./
  with:
    target: "./dist"
    depth: "2"
    min-score: "80"
    redteam: "true"
    sarif-output: "agentguard.sarif"
```

---

## Local Development, Build & Verification

Requires **Node.js 22+**.

```bash
npm run build
npm test
npm run audit:self
npm run benchmark:official
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
