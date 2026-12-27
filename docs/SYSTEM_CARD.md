# AgentGuard System Card

## Overview

AgentGuard v1.4.8 is an Apache-2.0 licensed security analyzer and optional outbound-request gate for Open Agentic Web metadata and integrations. It evaluates published manifests, instructions, peer relationships, and request targets, then produces findings, policy decisions, and reports. It does not certify that an agent is safe.

## Intended Use and Out-of-Scope Uses

Intended use includes static review of public agent metadata, supply-chain and peer-risk analysis, CI policy enforcement, report generation, and optional gating of peer requests routed through the SDK.

AgentGuard is not an agent sandbox, endpoint protection system, complete secret scanner, or replacement for application authorization, human review, network egress controls, or incident response. It does not intercept traffic that does not pass through its SDK and should not be used to claim that all runtime behavior is safe.

## Architecture and Trust Boundaries

The scanner treats manifests, linked artifacts, tool descriptions, peer references, DNS answers, redirects, and exported finding text as untrusted. Controls include bounded static analysis, guarded fetches, URL and redirect validation, policy evaluation, and context-aware export escaping/redaction. The SDK only gates requests routed through it. See the [Threat Model](THREAT_MODEL.md) for assets, boundaries, mitigations, and regression-test mapping.

## Quantitative Evaluation Summary

In the 34-case v1.4.8 runtime evaluation, the confusion matrix improved from TP 19 / FP 1 / TN 13 / FN 1 to TP 20 / FP 0 / TN 14 / FN 0 (precision, recall, and F1: 95% to 100%; FPR: 7.1429% to 0%). The baseline history, current category metrics, and resolved boundaries are recorded in [EVAL_REPORT.md](EVAL_REPORT.md). This curated evaluation is separate from the repository's offline unit tests and the 562-site live corpus described in [SCAN_REPORT.md](SCAN_REPORT.md). The live-corpus measurements are observational and vantage-specific; they are not a held-out synthetic-evaluation score or a global availability claim.

## Known Limitations and Failure Boundaries

- DNS answers are validated but are not pinned to the socket used by default fetch adapters; DNS rebinding protection is therefore incomplete.
- Browser CORS rules can prevent JavaScript from reading some cross-origin response headers or bodies. AgentGuard cannot bypass browser CORS.
- Scanner, obfuscation, credential, and transitive-peer checks are static heuristics with bounded patterns. They can miss novel encodings or behaviors and can flag benign text; a clean result is not proof of safety.
- Secret redaction covers common formats only. Review reports before sharing them.
- Live-scan reachability in [SCAN_REPORT.md](SCAN_REPORT.md) is scoped to its tested vantage points, including Egyptian access networks. It must not be generalized into global availability or outage claims.

## Reproducibility

Run `npm run verify:release` for the offline release gates and `npm run eval` for the internal synthetic evaluation. The evaluation uses synthetic local fixtures and makes no network requests. Its committed Markdown report omits volatile timing values; console evaluation output includes runtime-measured per-category p50, p95, and maximum latency.
