# AgentGuard Ecosystem Scan Report

## Scope and Summary

On Dec 19, 2026, AgentGuard passively scanned the public `akshit9162/rayo` `data/index.json` seed corpus. The depth-0 scan covered 428 unique HTTPS sites; 420 were reachable and 366/420 (87.1%) passed conformance. Grades were A+ 221, A 64, B 60, C 41, D 25, and F 9; 3 of the 9 sites graded F were intentional test fixtures. Standard policy results were 221 ALLOW, 56 WARN, and 143 DENY.

Rates were measured after calibration on this same corpus, so they are not held-out.

## Calibration Changes

Version 1.0.2 includes 12 real-world and adversarial calibration fixes: eight prior fixes for optional `agent-mcp.json` 404 handling, explicit HTTPS peer allowlists, object `manifest.brand` names, defensive `sly_data` detection, BFS `maxPeerHops` depth, HTTP/transfer exfiltration verbs, deduplicated `sample_queries` injection scanning, and read-only LLM06 action prefixes; plus four fixes from the Rayo corpus:

- Clause-aware negation and shared-macro deduplication for LLM01 prompt-override findings.
- Verb-scoped negation and shared-cue deduplication for LLM02, with a short redacted matched-clause snippet in `evidence`.
- Shared token-boundary action classification and read-only prefixes across LLM06 and BRIDGE-01. This removes false positives such as `estimate_pv_payback` and `audit_transfer_quote` while preserving writes such as `reserve_hotel_room` and `issue_public_solar_certificate`, and surfacing real local write actions.
- At most one `LLM01: Missing 140-character consent-card brevity guardrail` finding per site.

## Depth-0 Results

| Metric | Before four Rayo fixes (v1) | After four Rayo fixes (v2) |
| :--- | :--- | :--- |
| Reachable | 419/428 | 420/428 |
| Conformance PASS | 366/419 (87.4%) | 366/420 (87.1%) |
| Grades | A+ 234, A 66, B 45, C 35, D 24, F 15 | A+ 221, A 64, B 60, C 41, D 25, F 9 |
| Standard policy | 234 ALLOW, 58 WARN, 127 DENY | 221 ALLOW, 56 WARN, 143 DENY |

The earlier results included four false 0/F outcomes from negated `commondefs` rules. In the calibrated results, 9 sites graded F, 3 of them are intentional test fixtures. Newly surfaced local write actions included `reserve_surplus`, `reserve_stock`, `submit_blind_application`, `send_to_cart`, and `submit_local_dsar`.

Across 420 reachable sites, `peer_policy.mode` values were `closed` 381, undefined 13, `open` 10, `allowlist` 6, `consent` 5, and one each of `ask`, `prompt`, `allow-with-consent`, `consent-required`, and `open-read-only`.

Leading findings were 58 missing/invalid BRIDGE-04 manifests, 41 missing/invalid `agent-mcp.json` files, 33 optional unpublished `agent-mcp.json` files, 33 open/missing/unsafe peer policies, 32 missing brevity guardrails (one per site), 21 missing/invalid `links.json` files, 6 explicit HTTPS allowlists, and 3 wildcard `callerOrigins: ["*"]` policies paired with write-capable bridge actions.

## Depth-2 Supply-Chain Results

Of 174 peer-linked sites targeted, 170 scans completed and 4 errored or timed out.

| Metric | Depth-0 direct grade | Depth-2 effective grade |
| :--- | :--- | :--- |
| A+ | 60 | 39 |
| A | 33 | 25 |
| B | 30 | 34 |
| C | 25 | 13 |
| D | 14 | 27 |
| F | 8 | 32 |

Effective A+ results fell 35%, A fell 24%, D grew about 1.9x, and F grew 4x. Standard policy at depth 2 returned 39 ALLOW (22.9%), 40 WARN (23.5%), and 91 DENY (53.5%). Transitive findings appeared on 165/170 sites; 76/170 (44.7%) lost score at depth 2, and 43/170 (25.3%) scored at least 85 directly while downstream peers carried tainted or critical findings.

An anonymized example: a 100/A+ site fell to 44/F because a downstream peer exposed wildcard-origin write actions; two 93/A sites fell to 21/F through 51/D peers. One deployed production site referenced `http://localhost` as a peer. Some linked test domains use RFC 2606 `.invalid` placeholders and are unreachable/WARN; some test fixtures intentionally break or loop peers.

## Verification

- `npm test`: 119/119 passing.
- `node scripts/adversarial_probe.mjs`: 12 handcrafted adversarial test cases, all detected.
- `npm run build` and `git diff --check`: clean.

## Scanning Etiquette

The Dec 19 passive scan used bounded concurrency (6 at depth 0, 4 at depth 2), timeouts, and read-only public fetches. Future automated re-scans should set an identifying `User-Agent` (for example, `AgentGuard-passive-scan`) and apply per-request pacing.

## Temporal Held-Out Evaluation (Dec 19 → Dec 22, 2026)

The source was 49 brand-new, unseen HTTPS sites added to `akshit9162/rayo` `data/index.json` between Dec 19 and Dec 22, 2026. We evaluated frozen AgentGuard `v1.0.2` at depth 0, concurrency 3, with a 150ms delay between requests.

Run 1 reached 32 / 49 sites (17 unreachable/timeout); 29 / 32 passed conformance (90.6%). Grades were A+ 21, A 4, B 2, C 4, D 1, F 0. The `standard` policy gate returned 21 ALLOW, 2 WARN, and 9 DENY (28.1%). Peer policy modes were `closed` 30, `open` 1, and the newly observed non-canonical string `consent-gated` 1.

Notable real `LLM06` actions surfaced were `issue_deletion_receipt`, `submit_local_dsar`, `submit_company_dsar`, `submit_local_claim`, `claim_lost_item`, and `remove_from_list`.

For repeatability, 6 sites were reachable across both immediate back-to-back runs; the rest timed out or were rate-limited on Run 2. All 6 had 0 score drift, 0 grade drift, and 0 SHA-256 drift. This is a small repeatability sample (`n=6`).

## Dec 24, 2026 Full Rayo Scan (v1.1.1, commit 05a2fff)

- **Index Metadata:** `schema_version: "1.1.1"`, `indexGeneratedAt: 2026-12-24T10:29:44.128Z`, `indexSha256: F147C4B663036AE3EFE7E356B740DE4812F0EDC0CBF49500EFA59F131B627080`, `562` unique HTTPS `n.site` URLs (`607` networks / `884` edges in Rayo index).

### Depth-0 Summary
- **Reachability & Conformance:** `553 / 562 (98.4%)` reachable, `9` timeouts reported as `unknown` (excluded from conformance rate, not counted as `fail`), `481 / 553 (87.0%)` conformance PASS.
- **Grades:** `A+ 296 (53.5%)` · `A 76 (13.7%)` · `B 73 (13.2%)` · `C 56 (10.1%)` · `D 36 (6.5%)` · `F 16 (2.9%)`.
- **Peer Policy Modes:** `closed: 503`, `undefined: 15`, `open: 13`, `allowlist: 7`, `consent: 5`, `open_listed: 4`, and `1` each of `ask`, `open-read-only`, `consent-gated`, `consent-required`, `allow-with-consent`, `prompt` (`25` `unknownModeSites`).
- **Direct Hidden-Unicode Traps:** `3 / 3` caught with `0` false positives across `550` normal sites.

### Dec 19 vs Dec 24 Overlap Comparison

| Metric | Dec 19 (`v1.0.2`) | Dec 24 (`v1.1.1`) | Notes |
| :--- | :--- | :--- | :--- |
| Index size | `428` sites | `562` sites | `+142` new sites |
| Overlapping subset | `420` reachable | `412` reachable (`8` `unknown`/unreachable) | `420` overlapping sites |
| Conformance PASS (same subset) | `366 / 420 (87.1%)` | `359 / 412 (87.1%)` | Tied on the same subset |

### Depth-2 Summary (`241` peer-linked targeted, `235` completed, `6` errors)
- **Direct Grades:** `A+ 100 · A 45 · B 30 · C 33 · D 19 · F 8`
- **Effective Grades:** `A+ 68 (-32%) · A 32 (-29%) · B 44 · C 19 · D 36 (~1.9×) · F 36 (4.5×)`
- **Transitive Impact:** `97 / 235 (41.3%)` dropped score; `206` with transitive findings; `11` sites transitively exposed to hidden-Unicode traps.

**Sites scoring `>= 85` directly while hiding downstream risk (`48 / 235`, `20.4%`):**

| Downstream signal | Sites | Share of 48 |
| :--- | :--- | :--- |
| Hidden-Unicode trap | 7 | 14.6% |
| Non-Unicode critical | 11 | 22.9% |
| High-only | 30 | 62.5% |

- **Offline Test Corpus:** See [`docs/TEST_CORPUS.md`](TEST_CORPUS.md) — `1,019 / 1,031 (98.8%)` passing (`12 known gaps, 0 silent`), kept explicitly separate from live website scans.

## Dec 25, 2026 2×2 Live Delta (v1.1.1 05a2fff vs main 62f9cd8)

The copied Dec 25 runner retained a cosmetic header label while executing `main` at `62f9cd8`; this comparison uses the pinned `index-dec24.json`, SHA-256 `F147C4B663036AE3EFE7E356B740DE4812F0EDC0CBF49500EFA59F131B627080` (`562` unique HTTPS `n.site` URLs).

### Depth-0 Summary

| Metric | v1.1.1 (`05a2fff`) | main (`62f9cd8`) |
| :--- | :---: | :---: |
| Reachable | `553 / 562` | `553 / 562` |
| Timeouts (kept separate from failures) | `9` | `9` |
| Conformance | `481 PASS / 72 FAIL` | `481 PASS / 72 FAIL` |
| Direct hidden-Unicode traps | `3` | `3` |
| `unknownModeSites` | `25` | `25` |
| Grades | `A+ 296 · A 76 · B 73 · C 56 · D 36 · F 16` | `A+ 222 · A 146 · B 68 · C 59 · D 37 · F 21` |

| Per-site snapshot status | Sites | Delta handling |
| :--- | :---: | :--- |
| `snapshot_hash_matched: true` | `522` | Included in scanner delta |
| Hash-drifted sites (`snapshot_hash_matched: false`) | `31` (`16` with score drops) | Separate site-drift counter; excluded from scanner delta and kept separate from `9` timeouts |
| Unavailable (timeouts) | `9` | Kept separate; no scanner delta |

| Transition | Sites | Detail |
| :--- | :---: | :--- |
| Improved | `3` | All hash-matched |
| Unchanged | `458` | — |
| Regressed | `92` | `76` hash-matched scanner delta; `16` hash-changed site drift |
| Reachability flips | `0` | — |

Grade transitions: `A+ 296→222 (-74)`, `A 76→146 (+70)`, `B 73→68 (-5)`, `C 56→59 (+3)`, `D 36→37 (+1)`, `F 16→21 (+5)`.

The hash-matched drops are real catches, with no Unicode false-positive spike. Their exact score-delta breakdown is:

- `-7` score delta (spot-checked `[medium] BRIDGE-05`): `66` sites
- `-22` score delta (spot-checked `[critical] BRIDGE-01`): `2` sites
- `-29` score delta (spot-checked `[critical] BRIDGE-01` + `[medium] BRIDGE-05`): `2` sites
- `-36` score delta (all 6 live-verified as `[critical] BRIDGE-01` `-22` + `[high] BRIDGE-02` `-14`; Grade F hostnames redacted): **6 sites**
- Other / remainder: `0` sites (sum = `76/76`)

This breakdown is limited to the `76` hash-matched scanner-delta drops (spot-checked rows `-7`, `-22`, and `-29` are labeled as **observed score deltas**, whereas `-36` is **6/6 verified by `ruleId`**: `-22 BRIDGE-01`, `-14 BRIDGE-02`, verified by Ahmed Sharaf against the Dec 25, 2026 live scan output `62f9cd8`). The separate hash-drift counter records all `31` hash-drifted sites (`improved: 0`, `unchanged: 15`, `dropped: 16`). The `9` timeouts represent **1 host family (`netlify.app`) affecting `9` sites** — not `9` independent site outages — and are labeled **`unverified path timeout`** (excluded from the failure denominator; `553` reachable sites is the denominator). A fixed 24-hour second-vantage retry from a separate network is scheduled due **Dec 27, 2026**: if it clears, rows are reclassified as `transient` with the retry timestamp; if it persists, they are reclassified as `blocked path` alongside each row's `last_successful_snapshot` date.

### Depth-2 Summary (`241` targeted, `238` completed, `3` errors)

| Metric | Result |
| :--- | :--- |
| Direct grades | `A+ 91 / A 53 / B 28 / C 33 / D 21 / F 12` |
| Effective grades | `A+ 59 / A 39 / B 37 / C 22 / D 33 / F 48` |
| Score drops | `101` |
| Clean direct scores `>=85` hiding downstream risk | `49` |
| Sites with transitive hidden-Unicode findings | `11` |
| Sites with transitive findings | `209` |
| Errors (kept separate from completed scans) | `3` |

The depth-2 change from `12` direct F to `48` effective F counts **unique sites, not findings**: each site is counted once among the `238` completed peer-linked sites.

## Dec 26 Live Regression Closure (`62f9cd8` vs. `v1.4.2` `6b17c8f`)

Running `v1.4.0` (`35131ff`) against the pinned 562-site Rayo corpus (`indexSha256: F147C4B663036AE3EFE7E356B740DE4812F0EDC0CBF49500EFA59F131B627080`) surfaced two real-world `LLM02` critical false-positive patterns on privacy-preserving manifests alongside transient batch timeouts (`18` same-hash score drops). We fixed both patterns in `v1.4.1` (`a6a52f9`: `share-alike` exclusion + restrictive `only send`/`send only` split-sentence guard) and `v1.4.2` (`6b17c8f`: defensive/reporting `leak`-noun exclusion such as `leak audit log`), then re-ran the full 562-site Depth-0 scan:

| Bucket (`62f9cd8` vs. `v1.4.2`) | Improved | Unchanged | Dropped | `PASS -> FAIL` | `FAIL -> PASS` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Same-hash (`529` sites) | `1` | `528` | **`0`** | **`0`** | `0` |
| Hash-drifted (`24` sites) | `1` | `23` | **`0`** | **`0`** | `0` |
| Unavailable (`unverified path timeout`, `netlify.app`) | ? | ? | ? | ? | `9` sites |

- **Reachability & Conformance:** `553 / 562 (98.4%)` reachable, `481 / 553 (87.0%)` PASS, `3` Unicode-finding sites (unchanged), `25` `unknownModeSites`.
- **Grades (`v1.4.2`):** `A+ 223`, `A 146`, `B 67`, `C 59`, `D 38`, `F 20`.

### `netlify.app` 24h Timeout Recheck (`2026-12-26T23:27:55Z`)

Re-checking all `9` `netlify.app` URLs (`1` host family, `9` sites) after `>24h` returned **`0 / 9` reachable** (`TimeoutError`, 10s per request). Excluded from the `553` reachable denominator pending a distinct-network / second-vantage confirmation (if it also times out from a second network, classify permanently as `blocked path`).

| as_of_utc | vantage | asn | vpn_relay | egress_prefix | control_result | result | n |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `2026-12-26T23:27:55Z` | `home_isp` (same vantage as Dec 24) | unrecorded | not noted | not_recorded | `0 PASS -> FAIL` across `553` reachable sites | `timeout` (`TimeoutError`, 10s) | `0 of 9` reachable |
| `2026-12-27T10:30:28.004Z` | `mobile_hotspot` | `AS24835` (Vodafone Egypt; BGP upstream `AS8452`) | `off` | `102.191.25.0/24` | `OK_200` (`https://example.com/`, same run) | `0/9 reachable (AbortError, 10s timeout)` | `9` |

_Scope note: Pair each future re-run row with its egress ASN, UTC date, tool version (`v1.5.2`+), and target-list SHA-256 hash so repeats on the same egress read as additions rather than changed scope._

Because `AS24835` routes through upstream `AS8452` (Telecom Egypt), the verdict across both local runs is **blocked path / unreachable from tested Egyptian access networks (not transient)** rather than claiming global downtime, while `0 PASS -> FAIL` across 553 reachable sites remains the negative control.

The upcoming second-vantage hotspot recheck, credited to OBSIDIAN Studio, will record a public egress prefix (for example, `/24` or `/48`, not a full IP) and a known-good control host checked in the same run.
