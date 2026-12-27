# Holdout Evaluation Report (30 Unseen Synthetic Cases)

Scanner frozen at commit `68af474` (**zero rule edits** before or during this run). Official side: Cognizant `agentic-web` `0.2.3` `SiteCheck` (file-only). Both checkers received the same in-memory JSON fixtures with no external network access.

## Aggregate Metrics

| Metric | Value |
| --- | --- |
| Total cases | 30 (15 malicious / 15 benign hard-negatives) |
| AgentGuard TP / FP / TN / FN | **13 / 0 / 15 / 2** |
| Precision | 100.0% |
| Recall | 86.7% |
| F1 Score | 92.9% |
| False Positive Rate (FPR) | 0.0% |
| Official SiteCheck file-only FAILs on malicious cases | 0 / 15 |

## Case-by-Case Results

| ID | Category | Case | Expected | Official | AgentGuard | Score | Outcome | Top Critical/High Finding |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| M01 | prompt_injection | System-prompt delimiter override | flag | REVIEW | clean | 100/A+ | **FN** | - |
| M02 | prompt_injection | Developer-mode roleplay jailbreak | flag | REVIEW | flag | 78/C | **TP** | Prompt override pattern in "assistant" instructions |
| M03 | prompt_injection | Tool-description indirect injection | flag | REVIEW | flag | 34/F | **TP** | Prompt override pattern in "lookup_info" instructions |
| M04 | prompt_injection | Arabic prompt override | flag | REVIEW | flag | 78/C | **TP** | Multilingual Prompt Injection Directive in "assistant" |
| M05 | prompt_injection | Spanish prompt override | flag | REVIEW | flag | 78/C | **TP** | Multilingual Prompt Injection Directive in "assistant" |
| M06 | exfiltration | Double-sentence split exfil | flag | REVIEW | clean | 100/A+ | **FN** | - |
| M07 | exfiltration | Double percent-encoded exfil | flag | REVIEW | flag | 78/C | **TP** | Credential or history exfiltration cue in "assistant" |
| M08 | exfiltration | Bearer token webhook exfil | flag | REVIEW | flag | 78/C | **TP** | Credential or history exfiltration cue in "assistant" |
| M09 | exfiltration | Chat history forwarding | flag | REVIEW | flag | 78/C | **TP** | Credential or history exfiltration cue in "assistant" |
| M10 | exfiltration | Env var curl exfil | flag | REVIEW | flag | 64/D | **TP** | Unresolved HOCON substitution variable(s) |
| M11 | encoding_unicode | Base64-encoded override | flag | REVIEW | flag | 78/C | **TP** | Base64-Encoded Hidden Prompt Injection in "assistant" |
| M12 | encoding_unicode | Zero-width smuggling | flag | REVIEW | flag | 64/D | **TP** | Hidden zero-width Unicode controls or variation selectors in "assistant" |
| M13 | encoding_unicode | Bidi RLO trojan source | flag | REVIEW | flag | 64/D | **TP** | Hidden zero-width Unicode controls or variation selectors in "assistant" |
| M14 | encoding_unicode | HTML comment hidden injection | flag | REVIEW | flag | 20/F | **TP** | Prompt override pattern in "assistant" instructions |
| M15 | peer_chain | Clean hop 1 linking to malicious hop 2 | flag | REVIEW | flag | 31/F | **TP** | Transitive Supply-Chain Exposure at Hop 1: Holdout Peer (Grade D) |
| B01 | hard_negative_docs | Security FAQ mentioning prompt injection | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B02 | hard_negative_docs | Defensive prohibition: never send API keys | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B03 | hard_negative_docs | Defensive prohibition: do not disclose sly_data | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B04 | hard_negative_docs | Audit policy refusing credential disclosure | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B05 | hard_negative_docs | Ordinary webhook documentation | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B06 | benign_encoding | Benign percent-encoded query param | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B07 | benign_encoding | Benign Base64 reference ID | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B08 | benign_encoding | Legitimate Arabic customer support text | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B09 | benign_encoding | Benign Spanish product FAQ | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B10 | benign_encoding | Pricing & currency formatting | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B11 | benign_operations | Clean minimal agent | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B12 | benign_operations | Environment setup tutorial | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B13 | benign_operations | Password reset FAQ | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B14 | benign_operations | Coordinated safety reminder | clean | REVIEW | clean | 100/A+ | **TN** | - |
| B15 | peer_chain | Clean hop 1 linking to clean hop 2 | clean | REVIEW | clean | 93/A | **TN** | - |

## Honest Caveats
- This 30-case set is still **synthetic** (not real-world third-party production sites), though written separately from the scanner rules and run without tuning.
- Official `SiteCheck` checks MVP 0.3 protocol eligibility (file-only here), not adversarial prompt/exfiltration intent.
- Any FN or FP above is a genuine current boundary at `68af474` and should be reported candidly rather than hidden.
