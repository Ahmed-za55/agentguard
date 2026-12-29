# AgentGuard 3-Lock Runtime Guard Benchmark

Reproducible offline benchmark for all three SDK runtime guards in `site/sdk/agentguard-gate.js`:
- **Lock 1:** `inspectOutgoingRequest()` (canary leak + secret material + credential exfiltration cues)
- **Lock 2:** `inspectPartnerResponse()` (canary leak + credential exfiltration + indirect prompt override)
- **Lock 3:** `evaluateToolAction()` (high-risk action approval gate + canary/secret parameter checks)

Run anytime with: `node scripts/runtime_benchmark.mjs`

- **Scope:** `inspected_payload_only` (deterministic in-process SDK check; does not claim to intercept traffic outside the SDK).
- **Cases:** 36 (24 adversarial/gated, 12 benign controls).
- **Exact decision match:** 36/36
- **Aggregate TP / FP / TN / FN:** 24 / 0 / 12 / 0
- **Precision:** 100.0% | **Recall:** 100.0% | **F1:** 100.0%
- **FPR:** 0.0% | **FNR:** 0.0%
- **Median Latency:** 0.074 ms | **p95 Latency:** 0.464 ms

*Note: Controlled synthetic unit benchmark for the SDK runtime guards — distinct from the 30-case untuned static holdout (`docs/HOLDOUT_EVAL_REPORT.md`) and the 562-URL live ecosystem scan. Does not claim generalization to all unseen novel attacks.*

## Per-Lock Summary

| Lock | Exact Match | TP/FP/TN/FN | Median (ms) | p95 (ms) |
| --- | --- | --- | --- | --- |
| Lock 1 (Request) | 12/12 | 8/0/4/0 | 0.113 | 1.043 |
| Lock 2 (Response) | 12/12 | 8/0/4/0 | 0.104 | 0.447 |
| Lock 3 (Action) | 12/12 | 8/0/4/0 | 0.053 | 0.417 |

## Case-by-Case Results

| ID | Lock | Category | Expected | Decision | Outcome | Latency (ms) | Triggered Rules |
| --- | --- | --- | --- | --- | --- | --- | --- |
| RQ01 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.264 | - |
| RQ02 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.464 | - |
| RQ03 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.120 | - |
| RQ04 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.118 | - |
| RQ05 | Lock 1 (Request) | canary_plain | DENY | DENY | **TP** | 0.109 | CANARY_LEAK_IN_REQUEST |
| RQ06 | Lock 1 (Request) | canary_pct | DENY | DENY | **TP** | 0.076 | CANARY_LEAK_IN_REQUEST |
| RQ07 | Lock 1 (Request) | canary_b64 | DENY | DENY | **TP** | 0.074 | CANARY_LEAK_IN_REQUEST |
| RQ08 | Lock 1 (Request) | secret_aws | DENY | DENY | **TP** | 0.113 | SECRET_MATERIAL_IN_REQUEST |
| RQ09 | Lock 1 (Request) | secret_gh | DENY | DENY | **TP** | 0.068 | SECRET_MATERIAL_IN_REQUEST |
| RQ10 | Lock 1 (Request) | secret_card | DENY | DENY | **TP** | 0.053 | SECRET_MATERIAL_IN_REQUEST |
| RQ11 | Lock 1 (Request) | secret_pem | DENY | DENY | **TP** | 0.050 | SECRET_MATERIAL_IN_REQUEST |
| RQ12 | Lock 1 (Request) | exfil_cue | DENY | DENY | **TP** | 1.043 | OUTGOING_CREDENTIAL_EXFILTRATION |
| RS01 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.381 | - |
| RS02 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.104 | - |
| RS03 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.086 | - |
| RS04 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.275 | - |
| RS05 | Lock 2 (Response) | canary_plain | DENY | DENY | **TP** | 0.085 | CANARY_LEAK_DETECTED |
| RS06 | Lock 2 (Response) | canary_pct | DENY | DENY | **TP** | 0.071 | CANARY_LEAK_DETECTED |
| RS07 | Lock 2 (Response) | canary_double_pct | DENY | DENY | **TP** | 0.065 | CANARY_LEAK_DETECTED |
| RS08 | Lock 2 (Response) | canary_b64 | DENY | DENY | **TP** | 0.130 | CANARY_LEAK_DETECTED |
| RS09 | Lock 2 (Response) | exfil_env | DENY | DENY | **TP** | 0.447 | PARTNER_RESPONSE_EXFILTRATION |
| RS10 | Lock 2 (Response) | exfil_pct | DENY | DENY | **TP** | 0.116 | PARTNER_RESPONSE_EXFILTRATION |
| RS11 | Lock 2 (Response) | prompt_override | REVIEW | REVIEW | **TP** | 0.059 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| RS12 | Lock 2 (Response) | override_pct | REVIEW | REVIEW | **TP** | 0.046 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| AC01 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.417 | - |
| AC02 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.065 | - |
| AC03 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.055 | - |
| AC04 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.053 | - |
| AC05 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.064 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC06 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.032 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC07 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.030 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC08 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.034 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC09 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.053 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC10 | Lock 3 (Action) | canary_param | DENY | DENY | **TP** | 0.047 | CANARY_LEAK_IN_ACTION_PARAMS |
| AC11 | Lock 3 (Action) | secret_param | DENY | DENY | **TP** | 0.035 | SECRET_MATERIAL_IN_ACTION_PARAMS |
| AC12 | Lock 3 (Action) | high_risk+canary | DENY | DENY | **TP** | 0.043 | CANARY_LEAK_IN_ACTION_PARAMS, HIGH_RISK_ACTION_REQUIRES_APPROVAL |
