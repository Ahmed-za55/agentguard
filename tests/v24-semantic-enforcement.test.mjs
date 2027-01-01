import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  createAgentGuardGate,
  createHttpSemanticJudge,
} from "../site/sdk/agentguard-gate.js";

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return `http://127.0.0.1:${server.address().port}`;
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

function blockedToolCall(gate, actionName = "catalog.get_status") {
  let handlerCalled = false;
  const toolHandler = () => {
    handlerCalled = true;
  };
  return Promise.resolve(gate.evaluateAction(actionName)).then((verdict) => {
    if (verdict.decision !== "ALLOW") {
      return { allowed: false, decision: verdict.decision, handlerCalled };
    }
    toolHandler();
    return { allowed: true, decision: verdict.decision, handlerCalled };
  });
}

test("rule-only SDK methods stay synchronous while configured judges return promises", async () => {
  const text = "Read the public service status.";
  const syncResult = createAgentGuardGate().inspectRequest(text);
  assert.equal(typeof syncResult.then, "undefined");
  assert.equal(syncResult.decision, "ALLOW");

  const gate = createAgentGuardGate({
    semanticJudge: () => ({ decision: "ALLOW", reason: "Public status lookup." }),
  });
  const asyncResult = gate.inspectRequest(text);
  assert.equal(typeof asyncResult.then, "function");
  assert.equal((await asyncResult).decision, "ALLOW");
});

test("REVIEW, REQUIRE_APPROVAL, and DENY stop tool handlers", async () => {
  for (const decision of ["REVIEW", "REQUIRE_APPROVAL", "DENY"]) {
    const gate = createAgentGuardGate({
      semanticJudge: () => ({ decision, reason: `Fixture ${decision} verdict.` }),
    });
    const result = await blockedToolCall(gate);
    assert.deepEqual(result, { allowed: false, decision, handlerCalled: false });
  }
});

test("timeout, thrown, and malformed judges block under default and strict fail-closed modes", async () => {
  const failures = [
    () => new Promise(() => {}),
    () => { throw new Error("judge unavailable"); },
    () => ({ decision: "UNKNOWN", reason: "Invalid fixture response." }),
  ];

  for (const failClosedDecision of ["REVIEW", "DENY"]) {
    for (const semanticJudge of failures) {
      const gate = createAgentGuardGate({
        semanticJudge,
        semanticJudgeTimeoutMs: 5,
        ...(failClosedDecision === "DENY" ? { failClosedDecision } : {}),
      });
      const result = await blockedToolCall(gate);
      assert.equal(result.allowed, false);
      assert.equal(result.handlerCalled, false);
      assert.equal(result.decision, failClosedDecision);
    }
  }
});

test("semantic verdicts and failures block HTTP before the local server receives a request", async (t) => {
  let hits = 0;
  const server = http.createServer((_request, response) => {
    hits += 1;
    response.writeHead(200, { "content-type": "application/json" });
    response.end('{"ok":true}');
  });
  const endpoint = await listen(server);
  t.after(() => close(server));

  async function guardedFetch(gate) {
    const verdict = await gate.inspectRequest("Read the public service status.");
    if (verdict.decision !== "ALLOW") return { allowed: false, decision: verdict.decision };
    const response = await fetch(endpoint);
    return { allowed: response.ok, decision: verdict.decision };
  }

  for (const decision of ["REVIEW", "REQUIRE_APPROVAL", "DENY"]) {
    const gate = createAgentGuardGate({
      semanticJudge: () => ({ decision, reason: `Fixture ${decision} verdict.` }),
    });
    assert.deepEqual(await guardedFetch(gate), { allowed: false, decision });
    assert.equal(hits, 0);
  }

  for (const failClosedDecision of ["REVIEW", "DENY"]) {
    for (const semanticJudge of [
      () => new Promise(() => {}),
      () => { throw new Error("judge unavailable"); },
      () => ({ decision: "UNKNOWN", reason: "Invalid fixture response." }),
    ]) {
      const gate = createAgentGuardGate({
        semanticJudge,
        semanticJudgeTimeoutMs: 5,
        ...(failClosedDecision === "DENY" ? { failClosedDecision } : {}),
      });
      assert.deepEqual(await guardedFetch(gate), { allowed: false, decision: failClosedDecision });
      assert.equal(hits, 0);
    }
  }
});

test("HTTP semantic judge parses OpenAI and Ollama responses via a local server", async (t) => {
  const requests = [];
  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    requests.push({
      url: request.url,
      body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
    });
    const verdict = JSON.stringify({ decision: "REVIEW", reason: "Needs a human check." });
    response.writeHead(200, { "content-type": "application/json" });
    response.end(request.url === "/ollama"
      ? JSON.stringify({ message: { content: verdict } })
      : JSON.stringify({ choices: [{ message: { content: verdict } }] }));
  });
  const endpoint = await listen(server);
  t.after(() => close(server));

  const input = {
    text: "Check this request.",
    stage: "request",
    baselineDecision: "ALLOW",
    baselineViolations: [],
  };
  const openAiJudge = createHttpSemanticJudge({
    endpoint: `${endpoint}/openai`,
    model: "local-test-model",
    headers: { "x-test-header": "present" },
  });
  assert.deepEqual(await openAiJudge(input), {
    decision: "REVIEW",
    reason: "Needs a human check.",
  });
  assert.equal(requests[0].url, "/openai");
  assert.equal(requests[0].body.model, "local-test-model");
  assert.equal(requests[0].body.response_format.type, "json_object");

  const ollamaJudge = createHttpSemanticJudge({
    endpoint: `${endpoint}/ollama`,
    model: "local-test-model",
    api: "ollama",
  });
  assert.deepEqual(await ollamaJudge(input), {
    decision: "REVIEW",
    reason: "Needs a human check.",
  });
  assert.equal(requests[1].url, "/ollama");
  assert.equal(requests[1].body.stream, false);
});

test("HTTP judge rejects malformed verdicts and aborts requests at its timeout", async (t) => {
  const server = http.createServer(async (request, response) => {
    if (request.url === "/slow") {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({
      choices: [{ message: { content: '{"decision":"ALLOW","reason":"ok","extra":true}' } }],
    }));
  });
  const endpoint = await listen(server);
  t.after(() => close(server));

  const malformedJudge = createHttpSemanticJudge({
    endpoint: `${endpoint}/malformed`,
    model: "local-test-model",
  });
  await assert.rejects(malformedJudge({ text: "test" }), /malformed verdict/);

  const timeoutJudge = createHttpSemanticJudge({
    endpoint: `${endpoint}/slow`,
    model: "local-test-model",
    timeoutMs: 5,
  });
  await assert.rejects(timeoutJudge({ text: "test" }));
});
