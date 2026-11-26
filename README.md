# AgentGuard

**SSL Labs + Firewall for the Open Agentic Web (MVP Profile 0.3)**

AgentGuard is a 100% browser-native security, conformance, and trust auditor for Open Agentic Websites. It inspects any site's `agent-manifest.json`, `.network.json`, `links.json`, `agent-mcp.json`, and `actions.bridge` before your browser executes untrusted agent graphs.

---

## Hybrid Two-Layer Architecture

1. **Layer 1 — Deterministic Security & Trust Engine ([`site/js/auditor.js`](site/js/auditor.js))**
   - Zero external npm dependencies; runs instantly in any browser with **zero API key**.
   - Produces a `0–100` Trust Score, `A+`–`F` grade, interactive SVG agent/peer risk topology, SHA-256 rug-pull fingerprint, and a 1-Click Hardened `agent-manifest.json` patch.
2. **Layer 2 — 4-Agent Security Advisor ([`site/agentguard.hocon`](site/agentguard.hocon))**
   - Itself a 100% MVP Profile 0.3 conforming Open Agentic Website powered by the unmodified official `runtime/`.
   - Coordinates `security_coordinator`, `spec_and_cors_auditor`, `prompt_security_auditor`, and `trust_remediation_advisor` via BYOK chat and local `website_*` actions (`pin_site_fingerprint` gated behind `onActionConfirm`).

---

## Security & Conformance Checks

| Category | What AgentGuard Verifies |
| :--- | :--- |
| **Spec Conformance** | Valid `agent-manifest.json`, `front_man` present in `.network.json` `tools[]`, `links.json` (`version: 1`), `agent-mcp.json`, `actions.bridge` reachability, CORS `Access-Control-Allow-Origin`, and zero unresolved `${...}` HOCON variables. |
| **Peer & Policy Security** | Enforces `peer_policy.mode === "closed"`, flags wildcard `*` origins in `allowed_peers`, detects undeclared outbound peer URLs, missing `link_labels`, and missing 140-character consent-card brevity guardrails. |
| **Indirect Prompt Injection** | Scans `instructions` and `function.description` for instruction-override patterns and credential/history exfiltration cues (`api_key`, `sly_data`, full chat history). |
| **Zero-Width Smuggling & High-Risk Tools** | Detects invisible Unicode codepoints (`U+200B`–`U+200F`, `U+202A`–`U+202E`, `U+2060`, `U+FEFF`) and flags destructive/financial `actions.agentTools` verbs (`transfer`, `pay`, `delete`, `exec`, `admin`). |
| **SHA-256 Rug-Pull Pinning** | Computes canonical `SHA-256` digest via `crypto.subtle.digest` and pins baselines in `localStorage` to detect silent manifest or prompt swaps. |

---

## Local Development, Build & Verification

Requires **Node.js 22+**.

```bash
# 1. Build GitHub Pages bundle (dist/ with .nojekyll and demos/)
node scripts/build_dist.mjs

# 2. Serve dist/ locally with CORS headers
node ../reference/agentic-web/skills/agentify-website/scripts/serve_site.mjs dist --port 8080

# 3. Validate AgentGuard's own network with the official builder
node ../reference/agentic-web/skills/agentify-website/scripts/build_network.mjs site/agentguard.hocon --manifest site/agent-manifest.json --check

# 4. Run full Node.js test suite (auditor, demos, check_partner.mjs, dist/ end-to-end)
node --test "tests/*.test.mjs"
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
