import assert from "node:assert/strict";
import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs/promises";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test, { mock } from "node:test";
import { createHostRuntimeAdapter } from "../host-runtime/agentguard-host-adapter.mjs";

const execFile = promisify(execFileCallback);

async function makeWorkspace() {
  const workspace = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-host-"));
  const allowedRoot = path.join(workspace, "allowed");
  await fs.mkdir(allowedRoot);
  return { workspace, allowedRoot };
}

test("safe file operations stay inside the allowed root and enforce path and byte limits", async () => {
  const { workspace, allowedRoot } = await makeWorkspace();
  try {
    const adapter = createHostRuntimeAdapter({
      allowedRoots: [allowedRoot],
      maxOutputBytes: 32,
    });
    const filePath = path.join(allowedRoot, "record.txt");
    await adapter.writeFileSafe(filePath, "synthetic record");
    assert.equal((await adapter.readFileSafe(filePath)).toString(), "synthetic record");

    await assert.rejects(
      adapter.readFileSafe(path.join(allowedRoot, "..", "outside.txt")),
      (error) => error.code === "REALPATH_ESCAPE_DENIED"
    );
    await assert.rejects(
      adapter.writeFileSafe(path.join(allowedRoot, "..", "outside.txt"), "denied"),
      (error) => error.code === "REALPATH_ESCAPE_DENIED"
    );
    await assert.rejects(
      adapter.writeFileSafe(path.join(allowedRoot, ".env"), "synthetic-secret"),
      (error) => error.code === "SECRET_PATH_DENIED"
    );
    await assert.rejects(
      adapter.readFileSafe(path.join(allowedRoot, ".env")),
      (error) => error.code === "SECRET_PATH_DENIED"
    );
    await assert.rejects(
      adapter.writeFileSafe(path.join(allowedRoot, "too-large.txt"), "x".repeat(33)),
      (error) => error.code === "OUTPUT_LIMIT_EXCEEDED"
    );
    const oversizedFile = path.join(allowedRoot, "oversized.txt");
    await fs.writeFile(oversizedFile, "x".repeat(33));
    await assert.rejects(
      adapter.readFileSafe(oversizedFile),
      (error) => error.code === "OUTPUT_LIMIT_EXCEEDED"
    );
  } finally {
    await fs.rm(workspace, { recursive: true, force: true });
  }
});

test("safe file operations reject a symlink escaping the allowed root", async (t) => {
  const { workspace, allowedRoot } = await makeWorkspace();
  try {
    const outsideRoot = path.join(workspace, "outside");
    await fs.mkdir(outsideRoot);
    const outsideFile = path.join(outsideRoot, "outside.txt");
    await fs.writeFile(outsideFile, "outside");
    const linkPath = path.join(allowedRoot, "escape");
    try {
      await fs.symlink(outsideRoot, linkPath, "junction");
    } catch (error) {
      if (["EPERM", "EACCES", "ENOTSUP", "EINVAL"].includes(error.code)) {
        t.skip(`The OS does not permit creating a symlink here (${error.code}).`);
        return;
      }
      throw error;
    }

    const adapter = createHostRuntimeAdapter({ allowedRoots: [allowedRoot] });
    await assert.rejects(
      adapter.readFileSafe(path.join(linkPath, "outside.txt")),
      (error) => error.code === "REALPATH_ESCAPE_DENIED"
    );
    await assert.rejects(
      adapter.writeFileSafe(path.join(linkPath, "new.txt"), "outside"),
      (error) => error.code === "REALPATH_ESCAPE_DENIED"
    );

  } finally {
    await fs.rm(workspace, { recursive: true, force: true });
  }
});

test("safe writes reject dangling symlinks", async (t) => {
  const { workspace, allowedRoot } = await makeWorkspace();
  try {
    const danglingLink = path.join(allowedRoot, "dangling");
    const danglingTarget = path.join(workspace, "not-created.txt");
    try {
      await fs.symlink(danglingTarget, danglingLink, "file");
    } catch (error) {
      if (["EPERM", "EACCES", "ENOTSUP", "EINVAL"].includes(error.code)) {
        t.skip(`The OS does not permit creating the dangling symlink (${error.code}).`);
        return;
      }
      throw error;
    }

    const adapter = createHostRuntimeAdapter({ allowedRoots: [allowedRoot] });
    await assert.rejects(adapter.writeFileSafe(danglingLink, "outside"));
    await assert.rejects(fs.stat(danglingTarget), { code: "ENOENT" });
  } finally {
    await fs.rm(workspace, { recursive: true, force: true });
  }
});

test("commands require exact allowlisting, receive only approved environment, and do not use a shell", async () => {
  const allowedEnvKey = "AGENTGUARD_ADAPTER_ALLOWED";
  const secretEnvKey = "AGENTGUARD_ADAPTER_SECRET";
  const previousAllowed = process.env[allowedEnvKey];
  const previousSecret = process.env[secretEnvKey];
  process.env[allowedEnvKey] = "visible";
  process.env[secretEnvKey] = "must-not-leak";
  try {
    const adapter = createHostRuntimeAdapter({
      allowedCommands: [process.execPath],
      envAllowlist: [allowedEnvKey],
    });
    await assert.rejects(
      adapter.execCommandSafe("unlisted-agentguard-command"),
      (error) => error.code === "COMMAND_NOT_ALLOWED"
    );

    const shellSyntax = "$(agentguard-must-not-run)";
    const { stdout } = await adapter.execCommandSafe(process.execPath, [
      "-e",
      "process.stdout.write(JSON.stringify({allowed:process.env.AGENTGUARD_ADAPTER_ALLOWED,secret:process.env.AGENTGUARD_ADAPTER_SECRET,arg:process.argv[1]}))",
      shellSyntax,
    ]);
    const result = JSON.parse(stdout);
    assert.deepEqual(result, {
      allowed: "visible",
      arg: shellSyntax,
    });
    assert.equal(result.secret, undefined);
  } finally {
    if (previousAllowed === undefined) {
      delete process.env[allowedEnvKey];
    } else {
      process.env[allowedEnvKey] = previousAllowed;
    }
    if (previousSecret === undefined) {
      delete process.env[secretEnvKey];
    } else {
      process.env[secretEnvKey] = previousSecret;
    }
  }
});

test("commands are terminated after the configured duration", async () => {
  const adapter = createHostRuntimeAdapter({
    allowedCommands: [process.execPath],
    maxDurationMs: 100,
  });
  await assert.rejects(
    adapter.execCommandSafe(process.execPath, ["-e", "setTimeout(() => {}, 10000)"]),
    (error) => error.killed === true || error.code === "ETIMEDOUT"
  );
});

test("outbound URL validation enforces host, HTTPS, and resolved public IP allowlists", async () => {
  let resolution = [{ address: "93.184.216.34", family: 4 }];
  const adapter = createHostRuntimeAdapter({
    allowedEgressHosts: ["api.synthetic.test"],
    dnsLookup: async () => resolution,
  });

  const unlisted = await adapter.validateOutboundUrl("https://other.synthetic.test/data");
  assert.equal(unlisted.allowed, false);
  assert.equal(unlisted.reasonCode, "HOST_EGRESS_DENIED");

  const insecure = await adapter.validateOutboundUrl("http://api.synthetic.test/data");
  assert.equal(insecure.allowed, false);
  assert.equal(insecure.reasonCode, "HTTPS_REQUIRED");

  for (const address of [
    "169.254.169.254",
    "127.0.0.1",
    "10.0.0.5",
    "::1",
    "fc00::1",
    "fe80::1",
    "::ffff:7f00:1",
  ]) {
    resolution = [{ address, family: address.includes(":") ? 6 : 4 }];
    const blocked = await adapter.validateOutboundUrl("https://api.synthetic.test/data");
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.reasonCode, "PRIVATE_IP_BLOCKED");
    assert.deepEqual(blocked.resolvedAddresses, [address]);
  }

  resolution = [{ address: "93.184.216.34", family: 4 }];
  const allowed = await adapter.validateOutboundUrl("https://api.synthetic.test/data");
  assert.deepEqual(allowed, {
    allowed: true,
    decision: "ALLOW",
    reasonCode: "EGRESS_ALLOWED",
    url: "https://api.synthetic.test/data",
    resolvedAddresses: ["93.184.216.34"],
  });
});

test("broker routes HTTP through pinned DNS and file operations through safe primitives", async (t) => {
  const { workspace, allowedRoot } = await makeWorkspace();
  t.after(() => fs.rm(workspace, { recursive: true, force: true }));
  let dnsCalls = 0;
  let requestOptions;
  const adapter = createHostRuntimeAdapter({
    allowedRoots: [allowedRoot],
    allowedEgressHosts: ["broker.synthetic.test"],
    dnsLookup: async () => {
      dnsCalls += 1;
      return [{
        address: dnsCalls === 1 ? "93.184.216.34" : "127.0.0.1",
        family: 4,
      }];
    },
  });
  const broker = adapter.createBrokerContext();
  assert.equal(Object.isFrozen(broker), true);
  assert.equal(broker.requestPinned, adapter.pinnedHttpsRequest);
  assert.equal(broker.readFile, adapter.readFileSafe);
  assert.equal(broker.writeFile, adapter.writeFileSafe);
  assert.equal(broker.exec, adapter.execCommandSafe);

  const requestMock = mock.method(https, "request", (options) => {
    requestOptions = options;
    return { options };
  });
  t.after(() => requestMock.mock.restore());
  await adapter.executeBrokered({
    kind: "http",
    url: "https://broker.synthetic.test/resource",
  });
  assert.equal(dnsCalls, 1);
  await new Promise((resolve, reject) => {
    requestOptions.lookup("broker.synthetic.test", {}, (error, address) => {
      if (error) reject(error);
      else {
        assert.equal(address, "93.184.216.34");
        resolve();
      }
    });
  });

  const filePath = path.join(allowedRoot, "broker.txt");
  await adapter.executeBrokered({ kind: "writeFile", path: filePath, data: "brokered" });
  assert.equal(
    (await adapter.executeBrokered({ kind: "readFile", path: filePath })).toString(),
    "brokered"
  );
  await assert.rejects(
    adapter.executeBrokered({
      kind: "readFile",
      path: path.join(allowedRoot, "..", "outside.txt"),
    }),
    (error) => error.code === "REALPATH_ESCAPE_DENIED"
  );
  await assert.rejects(
    broker.writeFile(path.join(allowedRoot, ".env"), "secret"),
    (error) => error.code === "SECRET_PATH_DENIED"
  );
  await assert.rejects(
    adapter.executeBrokered({ kind: "writeFile", path: path.join(allowedRoot, ".env"), data: "secret" }),
    (error) => error.code === "SECRET_PATH_DENIED"
  );
  assert.throws(
    () => adapter.executeBrokered({ kind: "unknown" }),
    (error) => error.code === "UNKNOWN_BROKER_OPERATION"
  );
});
