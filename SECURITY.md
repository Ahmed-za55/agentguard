# Security Policy

## Supported release

| Release | Support status | License |
| --- | --- | --- |
| `v1.4.8` | Supported | Apache-2.0 |
| `v1.4.7` | Supported | Apache-2.0 |

Please include the AgentGuard version, affected component, reproduction steps, and impact in reports. Avoid placing credentials, private customer data, or undisclosed exploit details in public issues.

## Private vulnerability reporting

Use GitHub's **Private vulnerability reporting** for this repository (open the repository's **Security** tab and choose **Report a vulnerability**). No security-reporting email address is published in this repository; do not send reports to an assumed address. If private reporting is unavailable, contact the maintainers through a private GitHub channel rather than posting exploit details publicly.

The maintainers aim to acknowledge reports within **5 business days** and provide an initial triage assessment within **10 business days**. These are targets, not a guaranteed response or remediation SLA.

## Scope

In-scope components:

- The browser scanner and peer-graph auditing code in `site/js/`, including parsing, security analysis, DOM rendering, and report generation.
- The browser Firewall SDK in `site/sdk/agentguard-gate.js`, for behavior when calls are routed through its documented API.
- The Node.js CLI and local-file handling in `cli/`.
- The GitHub Action definition and its input handling in `action.yml`.
- Exported Markdown and HTML reports in `site/js/report-export.js`, SARIF output in `cli/sarif.mjs`, and the repository's release/CI verification paths.

Out-of-scope components:

- Vulnerabilities in third-party agent sites, peer services, model providers, GitHub Actions, Node.js, npm packages, or benchmark repositories themselves; report these to their respective maintainers.
- Bugs in an audited agent's own application/runtime that are unrelated to AgentGuard's scanner, SDK, CLI, Action, or report handling.
- Findings that are only scanner false positives/negatives without a security impact, feature requests, and availability limits outside AgentGuard's control. Scanner accuracy reports are still welcome through the private channel when they reveal a concrete bypass or security consequence.
