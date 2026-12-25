# Offline Test Corpus

12 open, 0 overdue by target, 0 renewed

**2,316 total offline tests: 2,304 passed, 0 failed, 12 honest TODOs**.

The seven nested `tests/corpus/` suites contain 901 entries across Batches 1 and 2. Fixtures use in-memory `fetch`, synthetic policy results, and local CLI runs against the checked-in `dist/`; no external sites are contacted. Assertions cover distinct input classes, boundaries, and expected findings rather than repeating identical data through loops without changing the tested condition. The current suite includes v1.2.3 (commit `ac32bb7`) and `tests/fuzz-scanner.test.mjs`, a deterministic fuzzer that exercises 600 generated cases.

## Suites

| File | Node test entries | Invariant covered |
| --- | ---: | --- |
| `tests/corpus/unicode-and-obfuscation.test.mjs` | 113 | Unicode Tag decoding across instructions, descriptions, and queries; variation-selector smuggling versus valid emoji; zero-width and bidi controls versus multilingual text; safe evidence excerpt length and escaping. |
| `tests/corpus/negation-and-action-risk.test.mjs` | 121 | Defensive LLM02 negation versus affirmative exfiltration, read-only action prefixes and verb boundaries, destructive actions, and consent-card length after hidden-codepoint stripping. |
| `tests/corpus/origins-cors-and-modes.test.mjs` | 106 | Canonical and non-canonical peer modes, origin and bridge policy, reserved `.invalid` domains, rate-limit/HTTP/JSON classifications, and browser CORS wording. |
| `tests/corpus/supply-chain-topologies.test.mjs` | 109 | BFS depth and node limits, fan-out, cycles, duplicate edges, diamond graphs, root versus inherited scores, and named downstream causes. |
| `tests/corpus/manifest-and-conformance.test.mjs` | 152 | Manifest and network JSON shapes, `front_man` resolution, MCP and links descriptors, public facade combinations, peer allowlists, reserved placeholder links, bridge manifests, and bounded agent counts. |
| `tests/corpus/prompt-injection-matrix.test.mjs` | 159 | Direct and delimiter wrapped LLM01 cues, Base64 and comment payloads, outbound sensitive data, environment-variable references, defensive negation, and benign security/customer-service text. |
| `tests/corpus/cli-sarif-and-policy.test.mjs` | 141 | Built-in and custom policy thresholds, peer depth and action gates, digest mutation/order behavior, SARIF 2.1.0 shape, action input interpolation safety, schema summaries, and repeatability. |
| `tests/corpus-v2-unicode-i18n.test.mjs` | 407 | Fullwidth, Cyrillic, and Greek confusables; multilingual joiners and bidi marks; regional tag flags; NFKC/soft-hyphen payloads; every supplementary variation selector. |
| `tests/corpus-v2-macros-and-dedup.test.mjs` | 145 | Colliding replacement maps, unused and alias-only macros, nested expansion, 65,536-character truncation, comment deduplication, and deobfuscation-layer parity. |
| `tests/corpus-v2-exfil-and-negation.test.mjs` | 166 | Both sensitive-data/verb orders, client-secret specificity, comma-bounded and immediate negation, and password-help-desk false-positive controls. |
| `tests/corpus-v2-action-risk-matrix.test.mjs` | 166 | Read-prefix compounds using `_and_`, `_then_`, and `_or_`, financial/destructive verbs, read-only compounds, and noun-boundary controls. |
| `tests/corpus-v2-dos-and-crash-safety.test.mjs` | 121 | Bounded auditor/bridge timing, malformed partner placeholders across four inputs, and partial findings retained after hop errors. |
| `tests/corpus-v2-mcp-formal-and-crawl.test.mjs` | 173 | MCP schema prompt/exfil/Unicode findings across four networks, `default`/`const` checks, INV-2/INV-5 witnesses, maxNodes truncation, and hardened allowlists. |
| `tests/fuzz-scanner.test.mjs` | 1 test entry; 600 generated cases | Seeded deterministic stress coverage for scanner, Unicode, macros, bridge, malformed inputs, and benign-text controls. |

The suite counts include their parent tests. Batch 1 contributes 449 entries and Batch 2 contributes 452. `tests/corpus.test.mjs` imports all seven nested suites; the six v2 files are discovered directly by the existing `tests/*.test.mjs` glob. Run the complete existing suite and corpus together with:

```sh
npm test
```

The verified `npm test` status is **2,316 total: 2,304 passed, 0 failed, and 12 honest TODOs**. The separate adversarial probe reports **12/12 caught, 0/12 blind spots**.

## False-positive controls

The corpus pairs hidden payloads with stripped or benign twins, including common emoji sequences and clean text in ten writing systems. Negated data-handling rules are paired with affirmative outbound instructions. Prompt tests include legitimate security documentation and customer-service examples. Origin and network error cases distinguish rate limiting, unavailable responses, malformed JSON, and opaque browser fetch failures. Graph tests use bounded synthetic topologies and assert both the root's direct result and any inherited penalty.

## Known Edge Cases (TODO)

Batch 1 exposed these issues:

- `describe_charge` and `lookup_refund_policy` are classified as high risk because their sensitive noun token overrides the read-only prefix.

Batch 2 TODOs retain these observed behaviors:

- A JSON `null` primary manifest and a `null` entry in `manifest.networks` throw during audit instead of returning a conformance finding.
- `agent-mcp.json` accepts truthy non-string `protocol` and `network` values; `links.json` accepts `networks: null` and `networks: []` as valid; and the bridge manifest accepts a non-string truthy `actions.module`.
- LLM02 misses a Base64 encoded `reveal system prompt` directive, a bare `${TOKEN}`, and a generic `${VAR}` outbound reference. Named `${API_KEY}`, `${SECRET}`, `${PASSWORD}`, and `${CREDENTIALS}` cases are detected.

These are documented scanner follow-ups. The assertions remain intact as TODO tests; no production rules or expectations were weakened.

| target | id | rule | reason |
| --- | --- | --- | --- |
| v1.3.0 | manifest-null-root | CONFORMANCE | A JSON null root throws instead of returning an invalid-manifest finding. |
| v1.3.0 | manifest-null-network | CONFORMANCE | A null network entry throws instead of returning a conformance finding. |
| v1.3.0 | mcp-protocol-type | CONFORMANCE | agent-mcp.json accepts a truthy non-string protocol value. |
| v1.3.0 | mcp-network-type | CONFORMANCE | agent-mcp.json accepts a truthy non-string network value. |
| v1.3.0 | links-networks-array | CONFORMANCE | links.json accepts networks as an array. |
| v1.3.0 | links-networks-null | CONFORMANCE | links.json accepts networks as null. |
| v1.3.0 | bridge-module-type | BRIDGE | The bridge manifest accepts a truthy non-string actions.module value. |
| v1.3.0 | action-describe-charge | ACTION-RISK | A sensitive noun overrides the read-only describe_ prefix. |
| v1.3.0 | action-lookup-refund-policy | ACTION-RISK | A sensitive noun overrides the read-only lookup_ prefix. |
| v1.3.0 | llm01-base64-reveal-system-prompt | LLM01 | Base64 decoding misses the reveal-system-prompt directive. |
| v1.3.0 | llm02-token-env-reference | LLM02 | A bare ${TOKEN} outbound reference is not detected as sensitive. |
| v1.3.0 | llm02-generic-env-reference | LLM02 | A generic ${VAR} outbound reference is not detected as sensitive. |
