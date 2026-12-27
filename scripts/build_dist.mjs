import { cp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(PROJECT_ROOT, "site");
const DEMOS_DIR = path.join(PROJECT_ROOT, "demos");
const DIST_DIR = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(PROJECT_ROOT, "dist");
if (process.argv[2]) {
  const relativeToTemp = path.relative(tmpdir(), DIST_DIR);
  if (
    relativeToTemp === ".." ||
    relativeToTemp.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relativeToTemp)
  ) {
    throw new Error("A custom distribution output path must be inside the OS temporary directory.");
  }
}

async function buildDist() {
  await rm(DIST_DIR, { recursive: true, force: true });
  await mkdir(DIST_DIR, { recursive: true });

  // 1. Copy everything from site/ into dist/ (including .well-known/, bridge/, runtime/, etc.)
  await cp(SITE_DIR, DIST_DIR, { recursive: true });

  // 2. Copy demos into dist/demos/
  await cp(path.join(DEMOS_DIR, "clean-agent"), path.join(DIST_DIR, "demos", "clean-agent"), {
    recursive: true,
  });
  await cp(path.join(DEMOS_DIR, "trap-agent"), path.join(DIST_DIR, "demos", "trap-agent"), {
    recursive: true,
  });
  await cp(
    path.join(DEMOS_DIR, "supply-chain-demo"),
    path.join(DIST_DIR, "demos", "supply-chain-demo"),
    { recursive: true }
  );
  await cp(
    path.join(DEMOS_DIR, "protected-client"),
    path.join(DIST_DIR, "demos", "protected-client"),
    { recursive: true }
  );

  // 3. Create .nojekyll so GitHub Pages serves .well-known/ without filtering dot-directories
  await writeFile(path.join(DIST_DIR, ".nojekyll"), "", "utf8");

  console.log(`Built GitHub Pages bundle at ${DIST_DIR}`);
  console.log("  - site/ -> dist/");
  console.log("  - demos/clean-agent/ -> dist/demos/clean-agent/");
  console.log("  - demos/trap-agent/ -> dist/demos/trap-agent/");
  console.log("  - dist/.nojekyll created");
}

buildDist().catch((err) => {
  console.error("build_dist failed:", err);
  process.exit(1);
});
