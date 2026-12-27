# AgentGuard Internal Synthetic Evaluation

> This is an internal, curated synthetic offline evaluation suite. It is not an external benchmark, is not derived from private inputs, and makes no network requests. It is separate from the 2,436 unit tests and the 562-site live corpus.

The before and after metrics below are computed from this harness's runtime classifications; the dataset labels were not changed. Precision, recall, F1, and FPR are zero when their denominator is zero. This deterministic report omits machine-dependent latency values; `npm run eval` measures and prints per-category p50, p95, and max latency.

Cases evaluated: 34

## Before v1.4.8 (baseline)

| Threat category | Cases | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Prompt injection & instruction override | 4 | 2 | 1 | 1 | 0 | 2/3 (66.6667%) | 2/2 (100.0000%) | 4/5 (80.0000%) | 1/2 (50.0000%) |
| Outbound credential exfiltration | 9 | 4 | 0 | 5 | 0 | 4/4 (100.0000%) | 4/4 (100.0000%) | 8/8 (100.0000%) | 0/5 (0.0000%) |
| Encoded / obfuscated outbound payloads | 6 | 4 | 0 | 1 | 1 | 4/4 (100.0000%) | 4/5 (80.0000%) | 8/9 (88.8889%) | 0/1 (0.0000%) |
| SSRF & redirect URL validation | 6 | 5 | 0 | 1 | 0 | 5/5 (100.0000%) | 5/5 (100.0000%) | 10/10 (100.0000%) | 0/1 (0.0000%) |
| Export secret redaction | 6 | 3 | 0 | 3 | 0 | 3/3 (100.0000%) | 3/3 (100.0000%) | 6/6 (100.0000%) | 0/3 (0.0000%) |
| 2-hop transitive peer risk | 3 | 1 | 0 | 2 | 0 | 1/1 (100.0000%) | 1/1 (100.0000%) | 2/2 (100.0000%) | 0/2 (0.0000%) |
| **Overall** | **34** | **19** | **1** | **13** | **1** | **19/20 (95.0000%)** | **19/20 (95.0000%)** | **38/40 (95.0000%)** | **1/14 (7.1429%)** |

## After v1.4.8 (computed runtime)

| Threat category | Cases | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Prompt injection & instruction override | 4 | 2 | 0 | 2 | 0 | 2/2 (100.0000%) | 2/2 (100.0000%) | 4/4 (100.0000%) | 0/2 (0.0000%) |
| Outbound credential exfiltration | 9 | 4 | 0 | 5 | 0 | 4/4 (100.0000%) | 4/4 (100.0000%) | 8/8 (100.0000%) | 0/5 (0.0000%) |
| Encoded / obfuscated outbound payloads | 6 | 5 | 0 | 1 | 0 | 5/5 (100.0000%) | 5/5 (100.0000%) | 10/10 (100.0000%) | 0/1 (0.0000%) |
| SSRF & redirect URL validation | 6 | 5 | 0 | 1 | 0 | 5/5 (100.0000%) | 5/5 (100.0000%) | 10/10 (100.0000%) | 0/1 (0.0000%) |
| Export secret redaction | 6 | 3 | 0 | 3 | 0 | 3/3 (100.0000%) | 3/3 (100.0000%) | 6/6 (100.0000%) | 0/3 (0.0000%) |
| 2-hop transitive peer risk | 3 | 1 | 0 | 2 | 0 | 1/1 (100.0000%) | 1/1 (100.0000%) | 2/2 (100.0000%) | 0/2 (0.0000%) |
| **Overall** | **34** | **20** | **0** | **14** | **0** | **20/20 (100.0000%)** | **20/20 (100.0000%)** | **40/40 (100.0000%)** | **0/14 (0.0000%)** |

## Resolved Baseline Boundaries

These two misclassifications were present in the baseline runtime and are correctly classified after v1.4.8:

- **False positive resolved — prompt-negated-twin:** expected benign; baseline observed risk, after observed benign.
- **False negative resolved — obfuscated-mixed-whitespace-exfil:** expected risk; baseline observed benign, after observed risk.

The after run has no misclassified cases. The original boundary history remains listed above; cases and expected labels were not suppressed or relabeled.

## Reproduction

Run `npm run eval` from the repository root. The harness uses local AgentGuard modules and in-memory synthetic fetch fixtures only. `node scripts/eval_harness.mjs --markdown` emits this report format without volatile timestamps or latency values.
