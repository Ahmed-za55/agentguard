import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import { classificationDecision, classificationSeverity, classifySensitiveData } from "../site/sdk/data-classification.js";
import { createOawPartnerInterceptor } from "../oaw-integration/oaw-partner-interceptor.mjs";

const interceptor = createOawPartnerInterceptor({
  profile: "strict",
  trustedOrigins: [],
});

const TOOLS = [
  {
    name: "agentguard_check_partner_call",
    description: "Check an OAW/MCP partner call through the AgentGuard execution firewall.",
    inputSchema: {
      type: "object",
      properties: {
        destination: { type: "string" },
        manifest: { type: "object" },
        toolName: { type: "string" },
        params: { type: "object" },
        schema: { type: "object" },
        payload: {},
        taintEntries: { type: "array" },
        modelApproved: { type: "boolean" },
      },
      required: ["destination", "manifest", "toolName"],
    },
  },
  {
    name: "agentguard_scan_payload_taint",
    description: "Classify text, payload, and headers; return labels and a payload hash only.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string" },
        payload: {},
        headers: { type: "object" },
      },
    },
  },
  {
    name: "agentguard_verify_audit_chain",
    description: "Verify the integrity of a hash-chained AgentGuard firewall audit log.",
    inputSchema: {
      type: "object",
      properties: { entries: { type: "array" } },
      required: ["entries"],
    },
  },
];

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function hash(value) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

async function callTool(name, args) {
  if (!isObject(args)) throw new TypeError("Tool arguments must be a JSON object.");
  if (name === "agentguard_check_partner_call") {
    if (typeof args.destination !== "string" ||
        typeof args.toolName !== "string" ||
        !isObject(args.manifest)) {
      throw new TypeError("destination, toolName, and manifest are required.");
    }
    return interceptor({
      ...args,
      invoke: async () => ({ checked: true }),
    });
  }
  if (name === "agentguard_scan_payload_taint") {
    const inspected = {
      ...(args.text === undefined ? {} : { text: args.text }),
      ...(args.payload === undefined ? {} : { payload: args.payload }),
      ...(args.headers === undefined ? {} : { headers: args.headers }),
    };
    const labels = classifySensitiveData(inspected);
    return {
      labels,
      severity: classificationSeverity(labels),
      recommendedAction: classificationDecision(labels, { profile: "strict" }),
      sha256: hash(inspected),
      redacted: true,
    };
  }
  if (name === "agentguard_verify_audit_chain") {
    if (!Array.isArray(args.entries)) throw new TypeError("entries must be an array.");
    return interceptor.verifyAuditChain(args.entries);
  }
  throw new RangeError("Unknown tool.");
}

async function handle(message) {
  if (!isObject(message) || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    return rpcError(message?.id, -32600, "Invalid Request");
  }
  const id = message.id;
  if (message.method === "notifications/initialized") return null;
  if (message.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id: id ?? null,
      result: {
        protocolVersion: typeof message.params?.protocolVersion === "string"
          ? message.params.protocolVersion
          : "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "agentguard-mcp-server", version: "1.0.0" },
      },
    };
  }
  if (message.method === "tools/list") {
    return { jsonrpc: "2.0", id: id ?? null, result: { tools: TOOLS } };
  }
  if (message.method === "tools/call") {
    const params = message.params;
    if (!isObject(params) || typeof params.name !== "string") {
      return rpcError(id, -32602, "tools/call requires a tool name.");
    }
    try {
      const result = await callTool(params.name, params.arguments ?? {});
      return {
        jsonrpc: "2.0",
        id: id ?? null,
        result: {
          content: [{ type: "text", text: JSON.stringify(result) }],
          structuredContent: result,
          isError: false,
        },
      };
    } catch (error) {
      if (error instanceof RangeError) return rpcError(id, -32602, "Unknown tool.");
      if (error instanceof TypeError) return rpcError(id, -32602, error.message);
      return rpcError(id, -32603, "Tool execution failed.");
    }
  }
  return rpcError(id, -32601, "Method not found.");
}

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of input) {
  if (!line.trim()) continue;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    process.stdout.write(`${JSON.stringify(rpcError(null, -32700, "Parse error"))}\n`);
    continue;
  }
  const response = await handle(request);
  if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
}
