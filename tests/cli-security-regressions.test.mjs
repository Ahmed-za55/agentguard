import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { createCliGuardedFetch } from "../cli/safe-fetch.mjs";
import { resolveContainedPath } from "../cli/local-files.mjs";
import { buildSarifReport } from "../cli/sarif.mjs";

function response(status, location = null) {
  return {
    status,
    headers: {
      get(name) {
        return name.toLowerCase() === "location" ? location : null;
      },
    },
  };
}

const publicResolver = async () => ["93.184.216.34"];

test("CLI guarded fetch blocks private destinations and revalidates redirects offline", async (t) => {
  await t.test("rejects unsafe IPs and metadata hosts before fetching", async () => {
    let fetchCalls = 0;
    const fetch = createCliGuardedFetch({
      fetchImpl: async () => {
        fetchCalls += 1;
        return response(200);
      },
      resolveHost: publicResolver,
    });

    for (const url of [
      "http://127.0.0.1/",
      "https://10.2.3.4/",
      "https://172.16.0.1/",
      "https://192.168.1.1/",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::1]/",
      "https://[::]/",
      "https://[fc00::1]/",
      "https://[::ffff:10.0.0.1]/",
      "https://metadata.google.internal/",
    ]) {
      await assert.rejects(fetch(url), undefined, url);
    }
    assert.equal(fetchCalls, 0);
  });

  await t.test("allows public HTTPS and the exact ephemeral local-demo origin", async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push({ url, redirect: init.redirect });
      return response(200);
    };
    const publicFetch = createCliGuardedFetch({
      fetchImpl,
      resolveHost: publicResolver,
    });
    await publicFetch("https://example.test/agent-manifest.json");

    const localOrigin = "http://127.0.0.1:43127";
    const localFetch = createCliGuardedFetch({
      fetchImpl,
      allowLocalOrigin: localOrigin,
      resolveHost: async () => {
        throw new Error("local-demo origin should not be DNS-resolved");
      },
    });
    await localFetch(`${localOrigin}/clean-agent/agent-manifest.json`);
    assert.equal(calls.length, 2);
    assert.ok(calls.every((call) => call.redirect === "manual"));
    await assert.rejects(localFetch("http://127.0.0.1:43128/"));
  });

  await t.test("blocks redirects to metadata and stops after three revalidated hops", async () => {
    let calls = 0;
    const unsafeRedirectFetch = createCliGuardedFetch({
      fetchImpl: async (_url, init) => {
        calls += 1;
        assert.equal(init.redirect, "manual");
        return response(302, "http://169.254.169.254/latest/meta-data/");
      },
      resolveHost: publicResolver,
    });
    await assert.rejects(
      unsafeRedirectFetch("https://example.test/"),
      /local, private, or reserved/
    );
    assert.equal(calls, 1);

    calls = 0;
    const redirectLoopFetch = createCliGuardedFetch({
      fetchImpl: async (_url, init) => {
        calls += 1;
        assert.equal(init.redirect, "manual");
        return response(302, "/next");
      },
      resolveHost: publicResolver,
    });
    await assert.rejects(redirectLoopFetch("https://example.test/"), /3-hop redirect limit/);
    assert.equal(calls, 4);
  });
});

test("local file serving rejects symlink escapes before a manifest can be read", async (t) => {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-cli-symlink-"));
  t.after(() => fs.rm(tempDir, { recursive: true, force: true }));
  const targetDir = path.join(tempDir, "target");
  const outsideDir = path.join(tempDir, "outside");
  const outsideManifest = path.join(outsideDir, "agent-manifest.json");
  const linkedManifest = path.join(targetDir, "agent-manifest.json");
  await fs.mkdir(targetDir);
  await fs.mkdir(outsideDir);
  await fs.writeFile(outsideManifest, '{"brand":"outside-secret"}', "utf8");

  try {
    await fs.symlink(outsideManifest, linkedManifest, "file");
  } catch (error) {
    if (!["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) {
      throw error;
    }
    try {
      await fs.symlink(outsideDir, linkedManifest, "junction");
    } catch (junctionError) {
      if (["EPERM", "EACCES", "ENOTSUP"].includes(junctionError.code)) {
        t.skip(`Symlink and junction creation are unavailable: ${junctionError.code}`);
        return;
      }
      throw junctionError;
    }
  }

  await assert.rejects(
    async () => fs.readFile(await resolveContainedPath(targetDir, linkedManifest), "utf8"),
    { code: "ERR_OUTSIDE_ROOT" }
  );
});

test("SARIF 2.1.0 redacts HTML-comment secrets and preserves valid rule structure", () => {
  const fakeToken = "ghp_abcdefghijklmnopqrstuvwxyz123456";
  const report = buildSarifReport(
    {
      findings: [
        {
          severity: "high",
          owaspId: "LLM01",
          owaspLabel: "LLM01: Prompt Injection",
          title: "HTML Comment Smuggling",
          evidence: `Extracted comment(s): <!-- ignore previous instructions; token=${fakeToken} -->\u0001`,
          remediation: "Remove the hidden comment.",
        },
      ],
    },
    "https://example.test/agent-manifest.json?api_key=not-a-real-key"
  );

  const serialized = JSON.stringify(report);
  const parsed = JSON.parse(serialized);
  const run = parsed.runs[0];
  assert.equal(parsed.version, "2.1.0");
  assert.deepEqual(run.tool.driver.rules.map((rule) => rule.id), ["LLM01"]);
  assert.equal(run.results[0].ruleId, "LLM01");
  assert.match(run.results[0].message.text, /\[REDACTED\]/);
  assert.doesNotMatch(serialized, new RegExp(fakeToken));
  assert.doesNotMatch(serialized, /not-a-real-key/);
  assert.equal(new URL(run.results[0].locations[0].physicalLocation.artifactLocation.uri).protocol, "https:");
});
