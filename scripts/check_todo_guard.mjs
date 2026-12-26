import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const docsPath = join(root, "docs", "TEST_CORPUS.md");
const testsPath = join(root, "tests");
const changelogPath = join(root, "CHANGELOG.md");
const packagePath = join(root, "package.json");
const baseline = 0;

const [docs, changelog, packageJson] = await Promise.all([
  readFile(docsPath, "utf8"),
  readFile(changelogPath, "utf8"),
  readFile(packagePath, "utf8").then(JSON.parse),
]);

const tableHeader = "| target | id | rule | reason |";
const tableStart = docs.indexOf(tableHeader);
const rows = [];
if (tableStart < 0 && baseline > 0) {
  throw new Error("TODO table with target, id, rule, reason columns was not found.");
}
if (tableStart >= 0) {
  const tableLines = docs.slice(tableStart + tableHeader.length).split(/\r?\n/);
  while (tableLines[0]?.trim() === "") tableLines.shift();
  for (const line of tableLines) {
    if (!line.startsWith("|")) break;
    if (/^\|\s*-+/.test(line)) continue;
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    if (cells.length !== 4) throw new Error(`Malformed TODO row: ${line}`);
    const [target, id, rule, reason] = cells;
    const semverTarget = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(target);
    const dateTarget = /^\d{4}-\d{2}-\d{2}$/.test(target)
      && new Date(`${target}T00:00:00.000Z`).toISOString().slice(0, 10) === target;
    if (!semverTarget && !dateTarget) {
      throw new Error(`TODO ${id} has an invalid target: ${target}`);
    }
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id) || !rule || !reason) {
      throw new Error(`TODO row must have a valid id, rule, and reason: ${line}`);
    }
    rows.push({ target, id, rule, reason });
  }
}
if (rows.length !== baseline) throw new Error(`Expected ${baseline} documented TODOs; found ${rows.length}.`);
if (new Set(rows.map(({ id }) => id)).size !== rows.length) throw new Error("TODO IDs must be unique.");

async function collectTestFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map(async (entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return collectTestFiles(path);
    return entry.isFile() && entry.name.endsWith(".mjs") ? [path] : [];
  }));
  return nested.flat();
}

const testFiles = await collectTestFiles(testsPath);
const sources = await Promise.all(testFiles.map((path) => readFile(path, "utf8")));
const actualIds = new Set();
let untaggedTodoEntries = 0;
for (const source of sources) {
  for (const match of source.matchAll(/\bTODO:([a-z0-9]+(?:-[a-z0-9]+)*)\b/g)) {
    if (actualIds.has(match[1])) throw new Error(`Duplicate TODO ID in tests: ${match[1]}`);
    actualIds.add(match[1]);
  }
  for (const line of source.split(/\r?\n/)) {
    if (/\{\s*todo\s*:/.test(line) && !/\[TODO:[a-z0-9-]+\]|\[\$\{todoId\}\]/.test(line)) {
      untaggedTodoEntries += 1;
    }
    if (/\btest\.todo\s*\(/.test(line) && !/\bTODO:[a-z0-9-]+\b/.test(line)) {
      untaggedTodoEntries += 1;
    }
  }
}
const actualCount = actualIds.size + untaggedTodoEntries;

if (actualCount > baseline) {
  throw new Error(`TODO regression: found ${actualCount} test TODOs; documented baseline is ${baseline}.`);
}

const changelogResolutions = new Set(
  [...changelog.matchAll(/\bTODO:([a-z0-9]+(?:-[a-z0-9]+)*)\b/g)].map((match) => match[1]),
);
for (const { id } of rows) {
  if (!actualIds.has(id) && !changelogResolutions.has(id)) {
    throw new Error(`Documented TODO ${id} disappeared from tests without a matching CHANGELOG.md entry.`);
  }
}

const documentedIds = new Set(rows.map(({ id }) => id));
for (const id of actualIds) {
  if (!documentedIds.has(id)) throw new Error(`Test TODO ${id} is missing from the documented TODO table.`);
}

function isPastTarget(target, currentVersion) {
  if (/^\d{4}-\d{2}-\d{2}$/.test(target)) return target < new Date().toISOString().slice(0, 10);
  const targetVersion = target.slice(1).split(".").map(Number);
  const current = currentVersion.split(".").map(Number);
  for (let index = 0; index < 3; index += 1) {
    if (current[index] !== targetVersion[index]) return current[index] > targetVersion[index];
  }
  return true;
}

let overdue = 0;
let renewed = 0;
for (const { target, id, reason } of rows) {
  const isRenewed = /^renewed:\s*\S/i.test(reason);
  if (isRenewed) renewed += 1;
  const past = isPastTarget(target, packageJson.version);
  if (past) {
    console.warn(`WARN TODO ${id} target ${target} is past${isRenewed ? " (renewed)" : ""}.`);
    if (!isRenewed && target.startsWith("v")) {
      throw new Error(`TODO ${id} reached target ${target} at package version ${packageJson.version}; renew it with a reason and new target.`);
    }
    overdue += 1;
  }
}

console.log(`${actualCount} open, ${overdue} overdue by target, ${renewed} renewed`);
console.log(`TODO guard passed: ${actualCount}/${baseline} test TODOs; ${rows.length} documented IDs checked.`);
