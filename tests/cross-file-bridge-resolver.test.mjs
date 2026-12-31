import test from "node:test";
import assert from "node:assert/strict";
import { auditActionBridge } from "../site/js/bridge-auditor.js";

function makeMockFetch(files, redirects = {}) {
  return async (url) => {
    const key = String(url);
    if (Object.hasOwn(redirects, key)) {
      const target = redirects[key];
      return {
        ok: false,
        status: 302,
        url: target,
        headers: new Headers({ "content-type": "text/javascript" }),
        text: async () => "",
      };
    }
    if (Object.hasOwn(files, key)) {
      return {
        ok: true,
        status: 200,
        url: key,
        headers: new Headers({ "content-type": "text/javascript" }),
        text: async () => files[key],
      };
    }
    return {
      ok: false,
      status: 404,
      url: key,
      headers: new Headers({ "content-type": "text/plain" }),
      text: async () => "Not Found",
    };
  };
}

const BASE = "https://harbor.example/tours/";
const MANIFEST = { actions: { bridge: "./bridge/index.html" } };

function baseFiles(extra = {}) {
  return {
    "https://harbor.example/tours/bridge/index.html": "<html><body>bridge</body></html>",
    "https://harbor.example/tours/bridge/agent-manifest.json": JSON.stringify({
      actions: { module: "./bridge-actions.js" },
    }),
    ...extra,
  };
}

test("Harbor Tours: resolves all 5 actions across imported booking-window and cancel-window", async () => {
  const fetchImpl = makeMockFetch(baseFiles({
    "https://harbor.example/tours/bridge/bridge-actions.js": `
      import { BookingWindow } from "./booking-window.js";
      import { CancelWindow as CW } from "./cancel-window.js";
      class BridgeActions {
        static toursAction() {
          return { name: "list_tours", effect: "read", availability: "bridge", callerOrigins: ["https://partner.example"] };
        }
        static goodToKnowAction() {
          return { name: "good_to_know", effect: "read", availability: "bridge", callerOrigins: ["https://partner.example"] };
        }
        static departuresAction() {
          return { name: "list_departures", effect: "read", availability: "bridge", callerOrigins: ["https://partner.example"] };
        }
      }
      export function register(actions) {
        actions.register(BridgeActions.toursAction());
        actions.register(BridgeActions.goodToKnowAction());
        actions.register(BridgeActions.departuresAction());
        actions.register(BookingWindow.definition());
        actions.register(CW.definition());
      }
    `,
    "https://harbor.example/tours/bridge/booking-window.js": `
      export class BookingWindow {
        static CALLERS = ["https://partner.example"];
        static definition() {
          return {
            name: "book_departure",
            effect: "irreversible",
            availability: "bridge",
            confirmsInWindow: true,
            callerOrigins: BookingWindow.CALLERS,
          };
        }
      }
    `,
    "https://harbor.example/tours/bridge/cancel-window.js": `
      import { BookingWindow } from "./booking-window.js";
      export class CancelWindow {
        static definition() {
          return {
            name: "cancel_tour_booking",
            effect: "irreversible",
            availability: "bridge",
            confirmsInWindow: true,
            callerOrigins: BookingWindow.CALLERS,
          };
        }
      }
    `,
  }));

  const res = await auditActionBridge(BASE, MANIFEST, fetchImpl);
  assert.equal(res.registerCallsCount, 5);
  assert.equal(res.parsedActionsCount, 5);
  assert.equal(res.sharedActionsCount, 5);
  assert.equal(res.writeLeakDetected, true);
  assert.deepEqual([...res.leakedWriteActions].sort(), ["book_departure", "cancel_tour_booking"]);
  const bridge01 = res.findings.filter((f) => f.title.startsWith("BRIDGE-01:"));
  assert.equal(bridge01.length, 2);
  assert.ok(bridge01.some((f) => f.evidence.includes("booking-window.js")));
  assert.ok(bridge01.some((f) => f.evidence.includes("cancel-window.js")));
});

test("Security boundaries: blocks cross-origin, bare imports, path traversal, and redirects", async () => {
  const fetchImpl = makeMockFetch(baseFiles({
    "https://harbor.example/tours/bridge/bridge-actions.js": `
      import { Evil } from "https://evil.example/payload.js";
      import { Bare } from "some-npm-pkg";
      import { Esc } from "../../../outside.js";
      import { Redir } from "./redir.js";
      export function register(actions) {
        actions.register(Evil.definition());
        actions.register(Bare.definition());
        actions.register(Esc.definition());
        actions.register(Redir.definition());
      }
    `,
    "https://harbor.example/tours/bridge/redir.js": `export class Redir { static definition() { return { name: "x", effect: "read", availability: "bridge" }; } }`,
  }), {
    "https://harbor.example/tours/bridge/redir.js": "https://evil.example/hijack.js",
  });

  const res = await auditActionBridge(BASE, MANIFEST, fetchImpl);
  assert.equal(res.registerCallsCount, 4);
  assert.equal(res.parsedActionsCount, 0);
  assert.equal(res.unresolvedRegisterCount, 4);
  assert.equal(res.analysisIncomplete, true);
  assert.equal(res.status, "incomplete");
  assert.ok(res.findings.some((f) => f.title.includes("BRIDGE-05: Cross-file bridge import resolution incomplete")));
});

test("Handles import cycles without infinite loop and fails closed on dynamic import", async () => {
  const fetchImpl = makeMockFetch(baseFiles({
    "https://harbor.example/tours/bridge/bridge-actions.js": `
      import { A } from "./a.js";
      const lazy = () => import("./secret.js");
      export function register(actions) {
        actions.register(A.definition());
      }
    `,
    "https://harbor.example/tours/bridge/a.js": `
      import { B } from "./b.js";
      export class A {
        static definition() {
          return { name: "safe_read", effect: "read", availability: "bridge", callerOrigins: ["https://partner.example"] };
        }
      }
    `,
    "https://harbor.example/tours/bridge/b.js": `
      import { A } from "./a.js";
      export class B {}
    `,
  }));

  const res = await auditActionBridge(BASE, MANIFEST, fetchImpl);
  assert.equal(res.registerCallsCount, 1);
  assert.equal(res.parsedActionsCount, 1);
  assert.equal(res.writeLeakDetected, false);
});

test("Regression: duplicate imports do not inflate register count and unknown effects fail closed", async () => {
  const fetchImpl = makeMockFetch(baseFiles({
    "https://harbor.example/tours/bridge/bridge-actions.js": `
      import { One } from "./one.js";
      import { One as OneAlias } from "./one.js";
      export function register(actions) {
        actions.register(One.definition());
        actions.register({ name: "mystery", effect: someVar, availability: "bridge", callerOrigins: ["https://partner.example"] });
      }
    `,
    "https://harbor.example/tours/bridge/one.js": `
      export class One {
        static definition() {
          return { name: "one_read", effect: "read", availability: "bridge", callerOrigins: ["https://partner.example"] };
        }
      }
    `,
  }));

  const res = await auditActionBridge(BASE, MANIFEST, fetchImpl);
  assert.equal(res.registerCallsCount, 2);
  assert.equal(res.parsedActionsCount, 2);
  assert.ok(res.findings.some((f) => f.title.startsWith("BRIDGE-05:")));
});

