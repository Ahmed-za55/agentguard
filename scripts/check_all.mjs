import { execFileSync } from "node:child_process";

const node = process.execPath;
execFileSync(node, ["scripts/generate_sbom.mjs"], { stdio: "inherit" });
execFileSync(node, ["scripts/verify_release.mjs"], { stdio: "inherit" });
