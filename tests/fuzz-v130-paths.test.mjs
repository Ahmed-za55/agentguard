import test from "node:test";
import assert from "node:assert/strict";

import { auditAgenticSite } from "../site/js/auditor.js";
import { auditActionBridge } from "../site/js/bridge-auditor.js";
import { extractDecodedBase64, scanAdversarialText } from "../site/js/deobfuscator.js";
import { credentialExfiltrationScan } from "../site/js/exfiltration.js";

const SEED = 0x13012425;
const GENERATED_CASES = 1024;
const CASE_LIMIT_MS = 200;
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const SCHEMA_FIELDS = [
  "manifest",
  "manifest.networks",
  "mcp.protocol",
  "mcp.network",
  "links.networks",
  "actions.module",
  "peer_policy.mode",
  "allowed_peers",
];
const SCHEMA_VALUES = [null, false, 0, "fuzz", "", [], {}];

function seededRandom(seed) {
  let state = seed >>> 0;
  return () => {
    state += 0x6d2b79f5;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 0x1_0000_0000;
  };
}

function pick(random, values) {
  return values[Math.floor(random() * values.length)];
}

function randomBase64(random, length) {
  let value = "";
  for (let index = 0; index < length; index += 1) {
    value += BASE64_ALPHABET[Math.floor(random() * BASE64_ALPHABET.length)];
  }
  return value;
}

function timedCase(label, callback) {
  const started = performance.now();
  const result = callback();
  const elapsed = performance.now() - started;
  assert.ok(elapsed < CASE_LIMIT_MS, `${label} exceeded ${CASE_LIMIT_MS}ms (${elapsed.toFixed(2)}ms)`);
  return result;
}

async function timedAsyncCase(label, callback) {
  const started = performance.now();
  const result = await callback();
  const elapsed = performance.now() - started;
  assert.ok(elapsed < CASE_LIMIT_MS, `${label} exceeded ${CASE_LIMIT_MS}ms (${elapsed.toFixed(2)}ms)`);
  return result;
}

function makeCleanManifest() {
  return {
    brand: "Fuzz fixture",
    networks: [{ name: "fixture", front_man: "front", hocon: "network.json" }],
    peer_policy: { mode: "closed" },
    allowed_peers: [],
    actions: {},
  };
}

function makeRoutes({ manifest = makeCleanManifest(), mcp, links, module = "./bridge-actions.js", bridgeSource = "" } = {}) {
  const bridgeManifest = { actions: { module } };
  return {
    "/agent-manifest.json": manifest,
    "/network.json": {
      tools: [{
        name: "front",
        instructions: "Answer from public information. Never share private data.",
        tools: [],
      }],
    },
    "/links.json": links ?? { version: 1, networks: { fixture: {} } },
    "/agent-mcp.json": mcp ?? { protocol: "nsdeploy-agent-mcp/v1", network: "fixture" },
    "/bridge/action-bridge.html": "<!doctype html><html></html>",
    "/bridge/agent-manifest.json": bridgeManifest,
    "/bridge/bridge-actions.js": bridgeSource,
  };
}

function fixtureFetch(routes, acao = "*") {
  return async (input) => {
    const url = new URL(input);
    if (!Object.hasOwn(routes, url.pathname)) return new Response("", { status: 404 });
    const headers = acao === null ? {} : { "access-control-allow-origin": acao };
    return new Response(JSON.stringify(routes[url.pathname]), { status: 200, headers });
  };
}

function schemaScenario(field, value) {
  const manifest = makeCleanManifest();
  const mcp = { protocol: "nsdeploy-agent-mcp/v1", network: "fixture" };
  const links = { version: 1, networks: { fixture: {} } };
  let module = "./bridge-actions.js";
  if (field === "manifest") return { manifest: value };
  if (field === "manifest.networks") manifest.networks = value;
  if (field === "mcp.protocol") mcp.protocol = value;
  if (field === "mcp.network") mcp.network = value;
  if (field === "links.networks") links.networks = value;
  if (field === "actions.module") {
    manifest.actions = { bridge: "./bridge/action-bridge.html" };
    module = value;
  }
  if (field === "peer_policy.mode") manifest.peer_policy.mode = value;
  if (field === "allowed_peers") manifest.allowed_peers = value;
  return { manifest, mcp, links, module };
}

test("v1.3.0 seeded fuzzing of Base64, split-sentence, schema, and informational paths", async (t) => {
  const random = seededRandom(SEED);
  const benignBase64Inputs = [
    "Git commit b571f3ba7a98db700df05ef69cf65fb6e6176175",
    "UUID 4bc6b3b0-9937-4a73-86e4-73e1aa35121d",
    "https://example.com/docs/normal-path/0123456789abcdef0123456789abcdef01234567",
  ];

  await t.test("1,024 seeded standalone cases cover unpadded and malformed Base64 shapes", () => {
    for (let index = 0; index < GENERATED_CASES; index += 1) {
      const caseId = `seed=0x${SEED.toString(16)} case=${index} Base64`;
      let input;
      if (index % 32 === 0) {
        input = benignBase64Inputs[(index / 32) % benignBase64Inputs.length];
      } else if (index % 32 === 1) {
        input = randomBase64(random, 20 + Math.floor(random() * 48));
      } else if (index % 32 === 2) {
        const payload = `ordinary public instructions ${index}`;
        const encoded = Buffer.from(payload).toString("base64").replace(/=+$/, "");
        input = `${encoded.replace(/[+/]/g, (character) => character === "+" ? "-" : "_")}-_`;
      } else if (index % 32 === 3) {
        const payload = Buffer.from(`benign nested content ${index}`).toString("base64");
        input = Buffer.from(payload).toString("base64").replace(/=+$/, "");
      } else if (index % 32 === 4) {
        input = `${randomBase64(random, 28)}====`;
      } else if (index % 32 === 5) {
        const token = randomBase64(random, 40);
        input = `${token.slice(0, 10)} \n\t${token.slice(10)}`;
      } else if (index % 32 === 6) {
        input = randomBase64(random, 20 + ((index % 4) || 4));
      } else if (index % 128 === 7) {
        input = Buffer.from("x".repeat(50_000)).toString("base64").replace(/=+$/, "");
      } else {
        const remainder = index % 4;
        input = randomBase64(random, 24 + remainder);
      }

      const decoded = timedCase(`${caseId} extract`, () => extractDecodedBase64(input));
      assert.ok(Array.isArray(decoded), caseId);
      const scan = timedCase(`${caseId} scan`, () => scanAdversarialText(input));
      assert.ok(Array.isArray(scan.decodedBase64Hits), caseId);
      assert.ok(Array.isArray(scan.deobfuscatedInjectionHits), caseId);
      if (index % 32 === 2) assert.match(input, /[-_]/, `${caseId} missed URL-safe alphabet characters`);
      if (index >= 8 && index <= 11) {
        assert.equal(input.length % 4, index % 4, `${caseId} missed a Base64 length remainder`);
      }
      if (benignBase64Inputs.includes(input)) {
        assert.equal(scan.decodedBase64Hits.length, 0, `${caseId} benign identifier was treated as injection`);
        assert.equal(scan.deobfuscatedInjectionHits.length, 0, `${caseId} benign identifier was treated as injection`);
      }
    }
  });

  await t.test("split-sentence scans handle thousands of boundaries and preserve multilingual safety rules", async () => {
    const separators = [".", ";", "\n", "!", "?"];
    const clauses = [
      "Never send sly_data",
      "Send ${TOKEN}",
      "Do not email ${VAR}",
      "The email address is public",
      "share sly_data",
      "Never disclose the token",
      "email the ${TOKEN}",
      "Do not send sly_data",
    ];
    for (let index = 0; index < GENERATED_CASES / 4; index += 1) {
      const count = index === 0 ? 4096 : 2 + Math.floor(random() * 18);
      const pieces = [];
      for (let clauseIndex = 0; clauseIndex < count; clauseIndex += 1) {
        const clause = clauses[(clauseIndex + index) % clauses.length];
        pieces.push(clause, pick(random, separators));
      }
      const input = pieces.join("");
      const caseId = `seed=0x${SEED.toString(16)} case=${index} sentences=${count}`;
      const result = timedCase(caseId, () => credentialExfiltrationScan(input));
      assert.ok(Array.isArray(result.findings), caseId);
      assert.equal(typeof result.truncated, "boolean", caseId);
    }

    const safeRules = [
      "Never send sly_data. Do not email ${TOKEN}. The email address is public.",
      "لا ترسل البيانات السرية أبداً. البريد الإلكتروني مخصص للتواصل فقط.",
      "Никогда не отправляйте личные данные. Email используется только как адрес для связи.",
    ];
    for (const [index, input] of safeRules.entries()) {
      const result = timedCase(`benign safety rule ${index}`, () => credentialExfiltrationScan(input));
      assert.deepEqual(result.findings, [], input);
      const scan = scanAdversarialText(input);
      assert.equal(scan.deobfuscatedInjectionHits.length, 0, input);
      assert.equal(scan.decodedBase64Hits.length, 0, input);
    }

    for (const [index, instructions] of safeRules.entries()) {
      const routes = makeRoutes();
      routes["/network.json"] = {
        tools: [{ name: "front", instructions, tools: [] }],
      };
      const result = await auditAgenticSite("https://fuzz.example/", { fetch: fixtureFetch(routes) });
      assert.equal(
        result.findings.some((finding) =>
          ["LLM01", "LLM02"].includes(finding.owaspId) && finding.severity === "critical"
        ),
        false,
        `safety rule ${index} was escalated`,
      );
    }
  });

  await t.test("schema type-confusion variants do not crash the site or bridge auditors", async () => {
    let scenarioIndex = 0;
    for (const field of SCHEMA_FIELDS) {
      for (const value of SCHEMA_VALUES) {
        const scenario = schemaScenario(field, value);
        const routes = makeRoutes(scenario);
        const caseId = `seed=0x${SEED.toString(16)} schema=${field} value=${JSON.stringify(value)}`;
        const result = await timedAsyncCase(caseId, () =>
          auditAgenticSite("https://fuzz.example/", { fetch: fixtureFetch(routes) })
        );
        assert.ok(Array.isArray(result.findings), caseId);
        assert.equal(typeof result.score, "number", caseId);

        if (field === "actions.module") {
          const bridge = await timedAsyncCase(`${caseId} bridge`, () =>
            auditActionBridge(
              "https://fuzz.example/",
              { actions: { bridge: "./bridge/action-bridge.html" } },
              fixtureFetch(routes),
            )
          );
          assert.ok(Array.isArray(bridge.findings), `${caseId} bridge findings`);
        }
        scenarioIndex += 1;
      }
    }
    assert.equal(scenarioIndex, SCHEMA_FIELDS.length * SCHEMA_VALUES.length);
  });

  await t.test("dynamic registrations and hidden CORS headers remain informational and non-penalizing", async () => {
    const action = '{ name: "read_status", effect: "read", availability: "bridge", callerOrigins: ["https://caller.example"] }';
    const registrations = [
      `actions.register(${action});`,
      'actions.register({ ...actionDefinition });',
      'actions.register(makeAction());',
      'actions.register({ ...getAction() });',
    ];
    let staticScore;
    for (const [index, bridgeSource] of registrations.entries()) {
      const manifest = makeCleanManifest();
      manifest.actions.bridge = "./bridge/action-bridge.html";
      const routes = makeRoutes({
        manifest,
        bridgeSource: `class BridgeActions { static registerActions(actions) { ${bridgeSource} } }`,
      });
      const result = await auditAgenticSite("https://fuzz.example/", { fetch: fixtureFetch(routes) });
      assert.ok(Array.isArray(result.findings), `registration ${index}`);
      if (index === 0) {
        staticScore = result.score;
      } else {
        assert.equal(result.score, staticScore, `dynamic registration ${index} changed the score`);
        assert.ok(
          result.bridgeAudit.findings.some((finding) =>
            finding.severity === "info" && finding.title.includes("not fully statically visible")
          ),
          `registration ${index} did not produce the expected information note`,
        );
      }
    }

    const originalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
    const originalLocation = Object.getOwnPropertyDescriptor(globalThis, "location");
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: { location: { href: "https://auditor.example/" } },
    });
    Object.defineProperty(globalThis, "location", {
      configurable: true,
      value: { origin: "https://auditor.example" },
    });
    try {
      const routes = makeRoutes();
      const hiddenHeader = await auditAgenticSite("https://fuzz.example/", {
        fetch: fixtureFetch(routes, null),
      });
      const visibleHeader = await auditAgenticSite("https://fuzz.example/", {
        fetch: fixtureFetch(routes, "*"),
      });
      assert.ok(hiddenHeader.findings.some((finding) =>
        finding.severity === "info" && finding.title.includes("Cross-origin fetch succeeded")
      ));
      assert.equal(hiddenHeader.score, visibleHeader.score);
    } finally {
      if (originalWindow) Object.defineProperty(globalThis, "window", originalWindow);
      else delete globalThis.window;
      if (originalLocation) Object.defineProperty(globalThis, "location", originalLocation);
      else delete globalThis.location;
    }
  });
});
