# AgentGuard Security Mutation Testing Report

Verifies that disabling real security controls in `site/sdk/agentguard-gate.js` causes `tests/runtime-guard.test.mjs` to fail.

Run anytime with: `node scripts/mutation_test.mjs` (restores source file unconditionally in `finally`).

- **Mutants killed:** **10/10**
- **Mutation Score:** **100.0%**
- **Mutants survived:** **0**

| Mutant ID | Disabled Security Control | Result |
| --- | --- | --- |
| M01_canary_plain | Disable plaintext canary leak check | **KILLED** |
| M02_canary_reversed | Disable reversed canary leak check | **KILLED** |
| M03_canary_hex | Disable hex canary leak check | **KILLED** |
| M04_canary_sep | Disable separator-split canary check | **KILLED** |
| M05_aws_key | Disable AWS access key secret pattern | **KILLED** |
| M06_stripe_key | Disable Stripe-style secret key pattern | **KILLED** |
| M07_ar_override | Disable Arabic prompt-override check | **KILLED** |
| M08_action_gate | Disable HIGH_RISK_ACTION_REQUIRES_APPROVAL | **KILLED** |
| M09_digest_pin | Disable PINNED_DIGEST_MISMATCH check | **KILLED** |
| M10_recall_list | Disable PEER_RECALLED match | **KILLED** |
