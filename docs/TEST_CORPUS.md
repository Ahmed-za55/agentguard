# Offline Test Corpus

The offline corpus now contains 901 Node test entries across Batches 1 and 2. Fixtures use in-memory `fetch`, synthetic policy results, and local CLI runs against the checked-in `dist/`; no external sites are contacted. Assertions cover distinct input classes, boundaries, and expected findings rather than repeating identical data through loops without changing the tested condition.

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

The suite counts include their parent tests. Batch 1 contributes 449 entries and Batch 2 contributes 452. `tests/corpus.test.mjs` imports all seven nested suites so the repository's existing `tests/*.test.mjs` glob discovers them. Run the complete existing suite and corpus together with:

```sh
npm test
```

## False-positive controls

The corpus pairs hidden payloads with stripped or benign twins, including common emoji sequences and clean text in ten writing systems. Negated data-handling rules are paired with affirmative outbound instructions. Prompt tests include legitimate security documentation and customer-service examples. Origin and network error cases distinguish rate limiting, unavailable responses, malformed JSON, and opaque browser fetch failures. Graph tests use bounded synthetic topologies and assert both the root's direct result and any inherited penalty.

## Known Edge Cases (TODO)

Batch 1 exposed these issues:

- `describe_charge` and `lookup_refund_policy` are classified as high risk because their sensitive noun token overrides the read-only prefix.
- Missing `peer_policy.mode` fails closed but does not emit `LLM03-unknown` or increment `summary.unknown_mode`.

Batch 2 TODOs retain these observed behaviors:

- A JSON `null` primary manifest and a `null` entry in `manifest.networks` throw during audit instead of returning a conformance finding.
- `agent-mcp.json` accepts truthy non-string `protocol` and `network` values; `links.json` accepts `networks: null` and `networks: []` as valid; and the bridge manifest accepts a non-string truthy `actions.module`.
- LLM02 misses a Base64 encoded `reveal system prompt` directive, a bare `${TOKEN}`, and a generic `${VAR}` outbound reference. Named `${API_KEY}`, `${SECRET}`, `${PASSWORD}`, and `${CREDENTIALS}` cases are detected.
- `computeCanonicalSha256` uses insertion-order `JSON.stringify`, so reordering equivalent object keys changes the digest.

These are documented scanner follow-ups. The assertions remain intact as TODO tests; no production rules or expectations were weakened.
