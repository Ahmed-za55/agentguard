#!/usr/bin/env node
import { createHash } from "node:crypto";
import { readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function compareStrings(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function canonicalBytes(bytes) {
  const text = bytes.toString("utf8");
  if (text.includes("\0") || !Buffer.from(text, "utf8").equals(bytes)) return bytes;
  return Buffer.from(text.replace(/\r\n?/g, "\n"), "utf8");
}

function toPosixPath(filePath) {
  return filePath.split(path.sep).join("/");
}

async function filesUnder(root, relative = "") {
  const entries = await readdir(path.join(root, relative), { withFileTypes: true });
  const nested = await Promise.all(entries.map(async (entry) => {
    const child = path.join(relative, entry.name);
    if (entry.isDirectory()) return filesUnder(root, child);
    return entry.isFile() ? [child] : [];
  }));
  return nested.flat();
}

function packageComponent(name, entry) {
  const component = {
    type: "library",
    name,
  };
  if (typeof entry.version === "string") component.version = entry.version;
  if (typeof entry.license === "string") {
    component.licenses = [{ license: { name: entry.license } }];
  } else if (typeof entry.license?.type === "string") {
    component.licenses = [{ license: { name: entry.license.type } }];
  }
  return component;
}

function lockedPackages(lockfile) {
  const packages = [];
  if (lockfile.packages && typeof lockfile.packages === "object") {
    for (const [lockPath, entry] of Object.entries(lockfile.packages)) {
      if (!lockPath || !entry || typeof entry.name !== "string") continue;
      packages.push(packageComponent(entry.name, entry));
    }
    return packages;
  }

  function visit(dependencies = {}) {
    for (const [name, entry] of Object.entries(dependencies)) {
      if (!entry || typeof entry !== "object") continue;
      packages.push(packageComponent(name, entry));
      visit(entry.dependencies);
    }
  }
  visit(lockfile.dependencies);
  return packages;
}

export async function generateSbom(projectRoot = PROJECT_ROOT) {
  const packageJson = JSON.parse(await readFile(path.join(projectRoot, "package.json"), "utf8"));
  if (packageJson.license !== "Apache-2.0") {
    throw new Error('package.json must declare the license "Apache-2.0".');
  }

  const components = [];
  const relativePaths = (await filesUnder(path.join(projectRoot, "dist")))
    .map(toPosixPath)
    .sort(compareStrings);
  for (const relativePath of relativePaths) {
    const nativePath = path.join(projectRoot, "dist", ...relativePath.split("/"));
    components.push({
      type: "file",
      name: relativePath,
      hashes: [{ alg: "SHA-256", content: sha256(canonicalBytes(await readFile(nativePath))) }],
    });
  }

  const lockPath = path.join(projectRoot, "package-lock.json");
  let lockfile;
  try {
    lockfile = JSON.parse(await readFile(lockPath, "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  if (lockfile) components.push(...lockedPackages(lockfile));

  components.sort((left, right) =>
    compareStrings(left.type, right.type) ||
    compareStrings(left.name, right.name) ||
    compareStrings(left.version || "", right.version || "") ||
    compareStrings(JSON.stringify(left), JSON.stringify(right))
  );

  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      component: {
        type: "application",
        name: packageJson.name,
        version: packageJson.version,
        licenses: [{ license: { id: packageJson.license } }],
      },
    },
    components,
  };
  return `${JSON.stringify(bom, null, 2)}\n`;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outputPath = path.join(PROJECT_ROOT, "docs", "sbom.cdx.json");
  await writeFile(outputPath, await generateSbom(), "utf8");
  console.log(`Wrote ${path.relative(PROJECT_ROOT, outputPath).split(path.sep).join("/")}`);
}
