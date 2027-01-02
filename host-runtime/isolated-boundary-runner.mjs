import { Worker } from "node:worker_threads";

const RPC_OPERATIONS = Object.freeze([
  "readFile",
  "writeFile",
  "httpsRequest",
  "execCommand",
]);

const WORKER_BOOTSTRAP = String.raw`
const { parentPort, workerData } = require("node:worker_threads");
const vm = require("node:vm");
globalThis.fetch = undefined;
globalThis.XMLHttpRequest = undefined;

let nextId = 0;
const pending = new Map();
parentPort.on("message", (message) => {
  if (message.type === "rpc-result") {
    const request = pending.get(message.id);
    if (!request) return;
    pending.delete(message.id);
    if (message.error) {
      const error = new Error(message.error.message);
      error.code = message.error.code;
      request.reject(error);
    } else {
      request.resolve(message.value);
    }
  }
});

function rpc(operation) {
  const method = function (...args) {
    return new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      parentPort.postMessage({ type: "rpc", id, operation, args });
    });
  };
  Object.setPrototypeOf(method, null);
  return method;
}

const broker = {
  readFile: rpc("readFile"),
  writeFile: rpc("writeFile"),
  httpsRequest: rpc("httpsRequest"),
  execCommand: rpc("execCommand"),
};
Object.setPrototypeOf(broker, null);
Object.freeze(broker);
const sandbox = vm.createContext({
  broker,
  fetch: undefined,
  XMLHttpRequest: undefined,
  child_process: undefined,
  fs: undefined,
}, { codeGeneration: { strings: false, wasm: false } });
vm.runInContext(
  "Object.defineProperty(Object.prototype, 'constructor', { value: undefined, writable: false, configurable: false });" +
    "Object.defineProperty(Function.prototype, 'constructor', { value: undefined, writable: false, configurable: false });" +
    "Object.defineProperty(globalThis, 'constructor', { value: undefined, writable: false, configurable: false });",
  sandbox,
  { timeout: workerData.syncTimeoutMs }
);
const serializedInput = JSON.stringify(workerData.input);
vm.runInContext(
  "globalThis.input = JSON.parse(" + JSON.stringify(serializedInput) + ")",
  sandbox,
  { timeout: workerData.syncTimeoutMs }
);

(async () => {
  try {
    const result = await vm.runInContext(
      "(async () => { const handler = (" + workerData.handlerSource +
        "); return await handler({ ...input, broker, capabilities: broker }); })()",
      sandbox,
      { timeout: workerData.syncTimeoutMs }
    );
    parentPort.postMessage({ type: "result", value: result });
  } catch (error) {
    parentPort.postMessage({
      type: "result-error",
      error: { message: String(error && error.message || error), code: error && error.code },
    });
  }
})();
`;

function serializeHandler(handler) {
  const source = typeof handler === "function" ? handler.toString() : handler;
  if (typeof source !== "string" || !source.trim()) {
    throw new TypeError("handler must be a function or serialized function source.");
  }
  return source;
}

/**
 * Runs serialized handlers in a Worker and a restricted vm context. This
 * constrains JavaScript ambient access; it does not provide OS-kernel isolation.
 */
export async function runInIsolatedBoundary({
  handler,
  params = {},
  context = {},
  outboundPayload,
  broker,
  timeoutMs = 1000,
} = {}) {
  if (!broker || typeof broker !== "object") {
    throw new TypeError("broker must provide the host RPC operations.");
  }
  for (const operation of RPC_OPERATIONS) {
    if (typeof broker[operation] !== "function") {
      throw new TypeError(`broker.${operation} must be a function.`);
    }
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new TypeError("timeoutMs must be a positive safe integer.");
  }

  const input = JSON.parse(JSON.stringify({ params, context, outboundPayload }));
  const worker = new Worker(WORKER_BOOTSTRAP, {
    eval: true,
    env: {},
    workerData: {
      handlerSource: serializeHandler(handler),
      input,
      syncTimeoutMs: Math.max(1, Math.floor(timeoutMs / 2)),
    },
  });
  let settled = false;
  let timer;

  return new Promise((resolve, reject) => {
    function finish(error, value) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.removeAllListeners();
      void worker.terminate();
      if (error) reject(error);
      else resolve(value);
    }

    timer = setTimeout(() => {
      const error = new Error("ISOLATED_HANDLER_TIMEOUT");
      error.code = "ISOLATED_HANDLER_TIMEOUT";
      void worker.terminate();
      finish(error);
    }, timeoutMs);

    worker.on("message", async (message) => {
      if (message.type === "rpc") {
        const operation = RPC_OPERATIONS.includes(message.operation)
          ? message.operation
          : null;
        if (!operation || !Array.isArray(message.args)) {
          worker.postMessage({
            type: "rpc-result",
            id: message.id,
            error: { message: "BROKER_OPERATION_DENIED", code: "BROKER_OPERATION_DENIED" },
          });
          return;
        }
        try {
          const value = await broker[operation](...message.args);
          if (settled) return;
          worker.postMessage({ type: "rpc-result", id: message.id, value });
        } catch (error) {
          if (settled) return;
          worker.postMessage({
            type: "rpc-result",
            id: message.id,
            error: {
              message: String(error && error.message || error),
              code: error && error.code,
            },
          });
        }
      } else if (message.type === "result") {
        finish(null, message.value);
      } else if (message.type === "result-error") {
        const error = new Error(message.error?.message || "ISOLATED_HANDLER_FAILED");
        if (message.error?.code === "ERR_SCRIPT_EXECUTION_TIMEOUT") {
          error.message = "ISOLATED_HANDLER_TIMEOUT";
          error.code = "ISOLATED_HANDLER_TIMEOUT";
        } else if (typeof message.error?.code === "string") {
          error.code = message.error.code;
        }
        finish(error);
      }
    });
    worker.once("error", (error) => finish(error));
    worker.once("exit", (code) => {
      if (!settled) {
        const error = new Error(`ISOLATED_WORKER_EXITED_${code}`);
        error.code = "ISOLATED_WORKER_EXITED";
        finish(error);
      }
    });
  });
}
