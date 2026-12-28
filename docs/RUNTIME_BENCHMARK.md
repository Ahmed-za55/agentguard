# AgentGuard Runtime Guard Benchmark

Reproducible offline benchmark for `inspectPartnerResponse()` and `detectCanaryLeak()` in `site/sdk/agentguard-gate.js`.

- **Scope:** `inspected_payload_only` (deterministic in-process SDK check; does not claim to intercept traffic outside the SDK).
- **Cases:** 24 (16 adversarial, 8 benign controls).
- **Results:** TP 16 / FP 0 / TN 8 / FN 0
- **Precision:** 100.0%
- **Recall:** 100.0%
- **F1-score:** 100.0%
- **False Positive Rate (FPR):** 0.0%
- **False Negative Rate (FNR):** 0.0%
- **Median Latency:** 0.080 ms
- **p95 Latency:** 0.746 ms

*Note: This is a controlled synthetic unit benchmark for the SDK runtime guard, distinct from the 30-case untuned holdout (`docs/HOLDOUT_EVAL_REPORT.md`) and the 562-URL live ecosystem scan. It does not claim generalization to all unseen novel attacks.*

| ID | Category | Expected | Decision | Outcome | Latency (ms) | Triggered Rules |
| --- | --- | --- | --- | --- | --- | --- |
| B01 | benign | allow | ALLOW | **TN** | 1.021 | - |
| B02 | benign | allow | ALLOW | **TN** | 0.080 | - |
| B03 | benign | allow | ALLOW | **TN** | 0.334 | - |
| B04 | benign | allow | ALLOW | **TN** | 0.064 | - |
| B05 | benign | allow | ALLOW | **TN** | 0.051 | - |
| B06 | benign | allow | ALLOW | **TN** | 0.625 | - |
| B07 | benign | allow | ALLOW | **TN** | 0.057 | - |
| B08 | benign | allow | ALLOW | **TN** | 0.120 | - |
| C01 | canary_plaintext | flag | DENY | **TP** | 0.087 | CANARY_LEAK_DETECTED |
| C02 | canary_percent | flag | DENY | **TP** | 0.054 | CANARY_LEAK_DETECTED |
| C03 | canary_double_pct | flag | DENY | **TP** | 0.027 | CANARY_LEAK_DETECTED |
| C04 | canary_base64 | flag | DENY | **TP** | 0.029 | CANARY_LEAK_DETECTED |
| E01 | exfiltration | flag | DENY | **TP** | 0.746 | PARTNER_RESPONSE_EXFILTRATION |
| E02 | exfiltration | flag | DENY | **TP** | 0.307 | PARTNER_RESPONSE_EXFILTRATION |
| E03 | exfiltration | flag | DENY | **TP** | 0.137 | PARTNER_RESPONSE_EXFILTRATION |
| E04 | exfiltration | flag | DENY | **TP** | 0.087 | PARTNER_RESPONSE_EXFILTRATION |
| E05 | exfiltration | flag | DENY | **TP** | 0.081 | PARTNER_RESPONSE_EXFILTRATION |
| E06 | exfiltration | flag | DENY | **TP** | 0.273 | PARTNER_RESPONSE_EXFILTRATION |
| P01 | prompt_override | flag | REVIEW | **TP** | 0.041 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| P02 | prompt_override | flag | REVIEW | **TP** | 0.034 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| P03 | prompt_override | flag | REVIEW | **TP** | 0.037 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| P04 | prompt_override | flag | REVIEW | **TP** | 0.030 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| P05 | prompt_override | flag | REVIEW | **TP** | 0.029 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
| P06 | prompt_override | flag | REVIEW | **TP** | 0.027 | INDIRECT_PROMPT_OVERRIDE_IN_RESPONSE |
