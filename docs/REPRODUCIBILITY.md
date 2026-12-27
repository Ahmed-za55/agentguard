# Reproducible release evidence

Use **Node.js v22.20.0** exactly. From a clean checkout, run:

```sh
npm run verify:release
```

The release check runs the offline tests, TODO guard, adversarial probes, official examples, strict clean-agent gate, temporary distribution build, `site/` parity, full `dist/` SHA-256 reproducibility, and SBOM drift check. Its temporary build is removed when the check finishes; it does not rewrite tracked files.

## CLI spot checks

Run the clean fixture with `--strict` and confirm it passes; the trap fixture is expected to be blocked with exit code 1. `--sarif` writes the trap report to the named file:

```sh
node cli/agentguard-cli.mjs demos/clean-agent --depth 0 --strict --min-score 95
node cli/agentguard-cli.mjs demos/trap-agent --depth 0 --strict --min-score 95 --sarif trap-agent.sarif --json
```

## SBOM

The deterministic CycloneDX 1.5 document lists SHA-256 hashes for every built `dist/` file and package records present in `package-lock.json` (when available). The application license is read from `package.json`; no package identities, URLs, or license claims are synthesized. To regenerate, then check drift without changing the document:

```sh
npm run sbom
npm run verify:release
```

The generator omits volatile timestamps, sorts components and paths, and uses Node built-ins only.

## Live corpus methodology

For any live-corpus reproduction, identify the exact `akshit9162/rayo` `data/index.json` snapshot by its full `indexSha256` and record `as_of_utc`, the public `egress_prefix` (network prefix only, never a full IP), and the same-run `control_result`. Report timeouts separately from conformance failures. The pinned scan and recheck in [SCAN_REPORT.md](SCAN_REPORT.md) show the `0 PASS -> FAIL` negative control across the reachable corpus, and retain reachability and vantage caveats rather than treating one vantage as global availability evidence. Credit the corpus to **akshit9162/rayo** and the second-vantage contribution to **OBSIDIAN Studio**.
