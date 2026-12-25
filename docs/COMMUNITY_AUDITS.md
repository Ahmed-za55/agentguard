# Community Audits & Verification Notes

Public, read-only AgentGuard checks run with permission from site owners, published with full caveats and known scanner limitations.

## Guild Street (`https://guildstreet.site/`) — Dec 25, 2026 (v1.1.1 baseline, CLI `--depth 2`)

- **Score:** `100 / 100` (`Grade A+`, `Conformance: PASS`, `hidden_codepoints: 0`, `unknown_mode: 0`)
- **Canonical SHA-256 (pre-00:50 UTC redeploy):** `6fa14688c3ed599db965256251b7e9efe9c59d0b975346e54efdcb48b2c127d7`
- **Redeploy note:** Both Guild Street sites were redeployed at `2026-12-25T00:50Z`, so newer runs may produce different hashes.
- **Caveats (what `100 / A+` does not cover):**
  1. `bridgeAudit` reported `sharedActionsCount: 0` / `writeLeakDetected: false` because `bridge/bridge-actions.js` spreads an imported definition (`...MemberSearch.definition()`) — reproducing **AG-11** on an honest bridge. *(Note: enforcing strict `registerCallsCount > parsedActions.length` flagged both `guildstreet.site` and Cognizant's official `harbor_tours_agentified` reference example as `93/A`, so `v1.2.0` keeps the `100/A+` baseline test passing while tracking a future non-penalizing informational note.)*
  2. In `v1.1.1`, `hardenedManifestPatch` wiped the 5 legitimate `allowed_peers` origins to `[]`. **Fixed in `v1.2.0` (AG-20)** — verified live preserving `aiko`, `jp`, `mina`, `tomas`, and `arbiter`.
  3. Depth-2 followed `links.json` (`imports: []`), so `discoveredPeers: []` — only Hop 0 was audited, not the 5 listed `partner_sites`.
  4. Informational only: `peer_policy.visitor_brought.mode: "open"` is documented cleanly with per-round visitor approval; `didIdentity: NOT_PUBLISHED`; `agent_mcp.available: false` (explicit static bundle).

## Eddy Lee's Agent (`https://jp.guildstreet.site/`) — Dec 25, 2026 (v1.1.1 baseline, browser depth 2)

- **Score:** `97 / 100` (`Grade A+`, `Conformance: PASS`, `GATE: ALLOW`, Balanced `99 / 100`, MITRE `7 / 8 Defended`)
- **Canonical SHA-256 (pre-00:50 UTC redeploy):** `050740e83fe4f937ec29c08f6c52dfb339c3e31c5d34b120f158a4a2912a62a2`
- **Correction on the single `low` finding (`Access-Control-Allow-Origin header not visible`):** Raw response headers **do** send `Access-Control-Allow-Origin: *`. Browser JavaScript cannot read that header unless `Access-Control-Expose-Headers` lists it; a cross-origin `fetch()` succeeding in the browser is the actual proof.
- **Same caveats apply:** `bridgeAudit` and Hop-0 scope should be read alongside **AG-11** and `links.json` discovery.

## Acknowledgments

Thank you to **Guild Street (`leejpsd`)** for the 20-case code audit (`AG-01`–`AG-20`) resolved in **`v1.2.0`**.
