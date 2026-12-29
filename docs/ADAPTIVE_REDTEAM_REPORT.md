# AgentGuard Adaptive Red-Team Report

Automated mutation-based evasion testing against `site/sdk/agentguard-gate.js` runtime guards.

Run anytime with: `node scripts/adaptive_redteam.mjs`

- **Generated attack variants:** 60
- **Detected / gated:** **60/60 (100.0%)**
- **Bypasses found:** **0**

*Note: Automated rule-mutation coverage benchmark for known evasion families; does not prove immunity against arbitrary novel attacks.*

| Mutation Family | Detected / Total | Detection Rate |
| --- | --- | --- |
| canary_encoding | 16/16 | 100.0% |
| override_paraphrase | 16/16 | 100.0% |
| cookie_exfil_matrix | 12/12 | 100.0% |
| secret_formats | 8/8 | 100.0% |
| action_naming | 8/8 | 100.0% |
