import fs from "node:fs/promises";
import path from "node:path";

export async function resolveContainedPath(rootPath, candidatePath) {
  const [resolvedRoot, resolvedCandidate] = await Promise.all([
    fs.realpath(rootPath),
    fs.realpath(candidatePath),
  ]);
  const relativePath = path.relative(resolvedRoot, resolvedCandidate);
  if (
    relativePath === ".." ||
    relativePath.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relativePath)
  ) {
    const error = new Error("Requested file resolves outside the target directory.");
    error.code = "ERR_OUTSIDE_ROOT";
    throw error;
  }
  return resolvedCandidate;
}
