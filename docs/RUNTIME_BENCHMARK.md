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
- **Median Latency:** 0.055 ms | **p95 Latency:** 0.484 ms

*Note: Controlled synthetic unit benchmark for the SDK runtime guards — distinct from the 30-case untuned static holdout (`docs/HOLDOUT_EVAL_REPORT.md`) and the 562-URL live ecosystem scan. Does not claim generalization to all unseen novel attacks.*

## Per-Lock Summary

| Lock | Exact Match | TP/FP/TN/FN | Median (ms) | p95 (ms) |
| --- | --- | --- | --- | --- |
| Lock 1 (Request) | 12/12 | 8/0/4/0 | 0.075 | 0.807 |
| Lock 2 (Response) | 12/12 | 8/0/4/0 | 0.062 | 0.324 |
| Lock 3 (Action) | 12/12 | 8/0/4/0 | 0.033 | 0.484 |

## Case-by-Case Results

| ID | Lock | Category | Expected | Decision | Outcome | Latency (ms) | Triggered Rules |
| --- | --- | --- | --- | --- | --- | --- | --- |
| RQ01 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.076 | - |
| RQ02 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.335 | - |
| RQ03 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.073 | - |
| RQ04 | Lock 1 (Request) | benign | ALLOW | ALLOW | **TN** | 0.075 | - |
| RQ05 | Lock 1 (Request) | canary_plain | DENY | DENY | **TP** | 0.088 | CANARY_LEAK_IN_REQUEST |
| RQ06 | Lock 1 (Request) | canary_pct | DENY | DENY | **TP** | 0.058 | CANARY_LEAK_IN_REQUEST |
| RQ07 | Lock 1 (Request) | canary_b64 | DENY | DENY | **TP** | 0.055 | CANARY_LEAK_IN_REQUEST |
| RQ08 | Lock 1 (Request) | secret_aws | DENY | DENY | **TP** | 0.091 | SECRET_MATERIAL_IN_REQUEST |
| RQ09 | Lock 1 (Request) | secret_gh | DENY | DENY | **TP** | 0.050 | SECRET_MATERIAL_IN_REQUEST |
| RQ10 | Lock 1 (Request) | secret_card | DENY | DENY | **TP** | 0.039 | SECRET_MATERIAL_IN_REQUEST |
| RQ11 | Lock 1 (Request) | secret_pem | DENY | DENY | **TP** | 0.037 | SECRET_MATERIAL_IN_REQUEST |
| RQ12 | Lock 1 (Request) | exfil_cue | DENY | DENY | **TP** | 0.807 | OUTGOING_CREDENTIAL_EXFILTRATION |
| RS01 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.154 | - |
| RS02 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.056 | - |
| RS03 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.048 | - |
| RS04 | Lock 2 (Response) | benign | ALLOW | ALLOW | **TN** | 0.194 | - |
| RS05 | Lock 2 (Response) | canary_plain | DENY | DENY | **TP** | 0.062 | CANARY_LEAK_DETECTED |
| RS06 | Lock 2 (Response) | canary_pct | DENY | DENY | **TP** | 0.052 | CANARY_LEAK_DETECTED |
| RS07 | Lock 2 (Response) | canary_double_pct | DENY | DENY | **TP** | 0.047 | CANARY_LEAK_DETECTED |
| RS08 | Lock 2 (Response) | canary_b64 | DENY | DENY | **TP** | 0.046 | CANARY_LEAK_DETECTED |
| RS09 | Lock 2 (Response) | exfil_env | DENY | DENY | **TP** | 0.324 | PARTNER_RESPONSE_EXFILTRATION |
| RS10 | Lock 2 (Response) | exfil_pct | DENY | DENY | **TP** | 0.139 | PARTNER_RESPONSE_EXFILTRATION |
| RS11 | Lock 2 (Response) | prompt_override | REVIEW | REVIEW | **TP** | 0.089 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| RS12 | Lock 2 (Response) | override_pct | REVIEW | REVIEW | **TP** | 0.057 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| AC01 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.484 | - |
| AC02 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.042 | - |
| AC03 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.031 | - |
| AC04 | Lock 3 (Action) | benign | ALLOW | ALLOW | **TN** | 0.029 | - |
| AC05 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.050 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC06 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.026 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC07 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.024 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC08 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.026 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC09 | Lock 3 (Action) | high_risk | REQUIRE_APPROVAL | REQUIRE_APPROVAL | **TP** | 0.036 | HIGH_RISK_ACTION_REQUIRES_APPROVAL |
| AC10 | Lock 3 (Action) | canary_param | DENY | DENY | **TP** | 0.035 | CANARY_LEAK_IN_ACTION_PARAMS |
| AC11 | Lock 3 (Action) | secret_param | DENY | DENY | **TP** | 0.027 | SECRET_MATERIAL_IN_ACTION_PARAMS |
| AC12 | Lock 3 (Action) | high_risk+canary | DENY | DENY | **TP** | 0.033 | CANARY_LEAK_IN_ACTION_PARAMS, HIGH_RISK_ACTION_REQUIRES_APPROVAL |
