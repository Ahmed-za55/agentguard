# Threat Model

## Assets and boundaries

AgentGuard processes untrusted agent metadata and produces findings, policy decisions, and reports. The following boundaries are security-relevant:

| Boundary | Untrusted input / asset | Main controls and residual risk |
| --- | --- | --- |
| Remote manifests and peer graphs | Cross-origin manifests, network files, links, MCP metadata, and transitive peers | Bounded parsing/crawling, static prompt/exfiltration checks, peer policy analysis, and guarded fetches. A clean static result is not proof that a remote agent is safe. |
| Browser UI and DOM | Remote names, URLs, findings, and evidence rendered into the console | Escaping and sanitized report rendering reduce injection risk. Browser CORS rules can prevent JavaScript from reading some response headers or bodies. |
| Firewall SDK runtime | Application-provided peer URLs and outbound request text | The SDK rejects unsafe targets, revalidates redirects, and checks supplied outbound text. It only governs traffic routed through the SDK; it does not sandbox an application or intercept unrelated requests. |
| CLI and local filesystem | User-selected paths, local files, URLs, DNS answers, redirects, and symlinks | URL validation, redirect revalidation, bounded redirects, and realpath root containment. DNS resolution is checked but not pinned to the socket used by the default fetch adapter. |
| GitHub Action and CI | Workflow inputs, target content, checkout state, and build outputs | Action inputs are passed through environment variables rather than interpolated into shell source; CI uses read-only repository permissions, disables checkout credential persistence, and runs sequenced release checks. Third-party Action supply-chain risk remains. |
| Exported Markdown, HTML, and SARIF | Untrusted finding text, URLs, evidence, and secret-like values | Context-specific escaping, unsafe-link neutralization, secret-like redaction, and SARIF URI encoding. Redaction uses patterns and cannot guarantee removal of every secret format. |

## Mitigation and regression map

The rows below map the security classes addressed in the `v1.4.0`–`v1.4.8` release line to implementation and regression tests in this repository. A test file is evidence of regression coverage, not a claim that every possible payload is detected.

| Vulnerability class | Mitigation files | Regression test files |
| --- | --- | --- |
| LLM02 credential/data exfiltration, including environment references, mixed whitespace, and precision against defensive wording | `site/js/exfiltration.js`, `site/js/auditor.js` | `tests/corpus-v2-exfil-and-negation.test.mjs`, `tests/corpus/prompt-injection-matrix.test.mjs`, `tests/v141-live-exfil-fps.test.mjs`, `tests/v142-leak-noun-fp.test.mjs`, `tests/v143-bypass-audit.test.mjs`, `tests/v148-eval-boundaries.test.mjs` |
| Direct, indirect, encoded, and delimiter-wrapped prompt injection, including coordinated defensive negation | `site/js/auditor.js`, `site/js/deobfuscator.js` | `tests/corpus/prompt-injection-matrix.test.mjs`, `tests/corpus/unicode-and-obfuscation.test.mjs`, `tests/v124-b64-and-split-sentences.test.mjs`, `tests/v148-eval-boundaries.test.mjs` |
| Unicode smuggling (confusables, bidi and invisible/Tag content) | `site/js/hidden-unicode.js`, `site/js/deobfuscator.js` | `tests/corpus/unicode-and-obfuscation.test.mjs`, `tests/corpus-v2-unicode-i18n.test.mjs`, `tests/v123-third-pass-exact.test.mjs` |
| SDK outbound credential exfiltration | `site/sdk/agentguard-gate.js`, `site/js/exfiltration.js` | `tests/sdk-gate.test.mjs` |
| SSRF and unsafe redirect following/revalidation in SDK and CLI fetches | `site/sdk/agentguard-gate.js`, `cli/safe-fetch.mjs` | `tests/sdk-gate.test.mjs`, `tests/cli-security-regressions.test.mjs` |
| Percent-encoding and plus-encoding bypasses in SDK outbound text | `site/sdk/agentguard-gate.js`, `site/js/exfiltration.js` | `tests/sdk-gate.test.mjs` |
| Local-file symlink escape | `cli/local-files.mjs`, `cli/agentguard-cli.mjs` | `tests/cli-security-regressions.test.mjs` |
| Secret redaction and escaping in HTML/Markdown/SARIF exports | `site/js/report-export.js`, `site/js/security-utils.js`, `cli/sarif.mjs` | `tests/report-export.test.mjs`, `tests/cli-security-regressions.test.mjs`, `tests/cli-sarif-integration.test.mjs` |
| GitHub Action input injection via shell interpolation | `action.yml` | `tests/corpus/cli-sarif-and-policy.test.mjs` |

## Known limitations

- DNS rebinding resistance is incomplete: hostname resolutions are validated, but the default fetch adapters do not pin the validated IP to the eventual connection. Strong pinning requires an IP-pinning fetch adapter.
- Browser CORS is enforced by the browser. AgentGuard cannot bypass it, and some cross-origin response headers are invisible unless the remote server exposes them.
- Scanner and peer-graph checks are static heuristics. They do not execute or sandbox an LLM, MCP server, browser, or agent tool; runtime behavior may differ from the analyzed text and metadata.
- Findings in `docs/SCAN_REPORT.md` describe the measured corpus and vantage points, not global availability. The latest failing-path evidence was unreachable from the tested Egyptian access networks (including an AS24835 Vodafone Egypt mobile-hotspot vantage with a successful same-run control); it does not establish that the affected sites are globally down.
- Secret redaction recognizes common patterns, not arbitrary credentials. Review and sanitize exported reports before sharing them outside the intended audience.
