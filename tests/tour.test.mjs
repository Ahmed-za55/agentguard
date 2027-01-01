import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { JUDGE_TOUR_STEPS, createJudgeTour } from "../site/js/tour.js";
import {
  clearSupplyChainAttackChainCards,
  renderSupplyChainAttackChainCards,
} from "../site/js/attack-graph.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

test("v2 1-Click 60s Interactive Judge Tour", async (t) => {
  await t.test("JUDGE_TOUR_STEPS follows findings, attack graph, offense, and crypto across all tabs", () => {
    assert.equal(JUDGE_TOUR_STEPS.length, 4);
    const tabs = JUDGE_TOUR_STEPS.map((s) => s.tabId);
    assert.deepEqual(tabs, ["tab-overview", "tab-topology", "tab-offense", "tab-crypto"]);
    assert.match(JUDGE_TOUR_STEPS[1].title, /5-Stage Supply-Chain Attack Graph/);
    assert.ok(JUDGE_TOUR_STEPS[2].actions.includes("runRuntimeSdkBlock"));
    assert.ok(JUDGE_TOUR_STEPS[3].actions.includes("appendMerkle"));
    for (const step of JUDGE_TOUR_STEPS) {
      assert.ok(step.title && step.callout);
    }
  });

  await t.test("attack-chain panel renders at the tour graph step and clears on unavailable scan", async () => {
    const report = {
      typedEdges: [
        { from: "untrusted-peer", to: "coordinator", edgeType: "flow" },
        { from: "coordinator", to: "records-tool", edgeType: "flow" },
        { from: "records-tool", to: "private-permission", edgeType: "flow" },
        { from: "private-permission", to: "exfiltration-tool", edgeType: "flow" },
      ],
      toxicPaths: [{
        path: ["untrusted-peer", "coordinator", "records-tool", "private-permission", "exfiltration-tool"],
        axisNodes: {
          UNTRUSTED_SOURCE: ["untrusted-peer"],
          PRIVATE_DATA_ACCESS: ["private-permission"],
          PRIVILEGED_SINK: ["exfiltration-tool"],
        },
        pathClass: "potential_flow_path",
      }],
    };
    const classes = new Set(["hidden"]);
    const panel = {
      innerHTML: "",
      classList: {
        add(name) { classes.add(name); },
        remove(name) { classes.delete(name); },
      },
    };
    const appSource = fs.readFileSync(path.join(__dirname, "..", "site", "js", "app.js"), "utf8");
    const tour = createJudgeTour({
      async auditPreset() {},
      switchTab(tabId) {
        if (tabId === "tab-topology") renderSupplyChainAttackChainCards(panel, report);
      },
    });

    await tour.start();
    await tour.next();
    assert.equal(classes.has("hidden"), false);
    for (const stage of ["untrusted_source", "agent", "tool", "sensitive_permission", "potential_impact"]) {
      assert.ok(panel.innerHTML.includes(stage));
    }
    assert.match(panel.innerHTML, /potential_exposure/);
    assert.match(panel.innerHTML, /Taint analyzer marks/);
    assert.match(panel.innerHTML, /inspectOutgoingRequest/);

    clearSupplyChainAttackChainCards(panel);
    assert.equal(panel.innerHTML, "");
    assert.equal(classes.has("hidden"), true);
    const resetBody = appSource.match(/function resetDashboardForUnavailable\(reason\) \{([\s\S]*?)\n\}/)?.[1] || "";
    assert.match(resetBody, /clearSupplyChainAttackChainCards\(attackChainSection\)/);
  });

  await t.test("createJudgeTour state machine steps cleanly through start -> next x 3 -> prev -> finish/exit", async () => {
    const events = [];
    const tour = createJudgeTour({
      async auditPreset(preset, depth) {
        events.push(`audit:${preset}:${depth}`);
      },
      switchTab(tabId) {
        events.push(`tab:${tabId}`);
      },
      async appendMerkleLog() {
        events.push("appendMerkle");
      },
      async runRedTeamSim() {
        events.push("redteam");
      },
      runRuntimeSdkBlock() {
        events.push("runtime-sdk-block");
      },
      async runFuzzSim() {
        events.push("fuzzer");
      },
      loadXrayAttack() {
        events.push("xray");
      },
      onFinish() {
        events.push("finish");
      },
      onExit() {
        events.push("exit");
      },
    });

    await tour.start();
    assert.equal(tour.getState().active, true);
    assert.equal(tour.getState().currentIndex, 0);

    await tour.next();
    assert.equal(tour.getState().currentIndex, 1);

    await tour.next();
    assert.equal(tour.getState().currentIndex, 2);

    await tour.prev();
    assert.equal(tour.getState().currentIndex, 1);

    await tour.next();
    await tour.next();
    assert.equal(tour.getState().currentIndex, 3);
    assert.equal(tour.getState().isLast, true);

    // Next on last step finishes tour
    await tour.next();
    assert.equal(tour.getState().active, false);
    assert.ok(events.includes("finish"));
    assert.ok(events.includes("appendMerkle"));
    assert.ok(events.includes("redteam"));
    assert.ok(events.includes("runtime-sdk-block"));
    assert.ok(events.includes("fuzzer"));
    assert.ok(events.includes("xray"));

    // Exit closes cleanly
    await tour.start();
    tour.exit();
    assert.equal(tour.getState().active, false);
    assert.ok(events.includes("exit"));
  });

  await t.test("tour callback failures are captured without rejecting the step", async () => {
    let errorMessage = null;
    const tour = createJudgeTour({
      async auditPreset() {
        throw new Error("manifest unavailable");
      },
      onError(message) {
        errorMessage = message;
      },
    });

    await tour.start();
    assert.equal(errorMessage, "manifest unavailable");
    assert.equal(tour.getState().busy, false);
    assert.equal(tour.getState().lastError, "manifest unavailable");
  });

  await t.test("dist/index.html contains #judge-tour-btn and #judge-tour-bar with zero inline onclick attributes", () => {
    const html = fs.readFileSync(path.join(DIST_ROOT, "index.html"), "utf8");
    assert.ok(html.includes('id="judge-tour-btn"'));
    assert.ok(html.includes('id="judge-tour-bar"'));
    assert.equal(/\bonclick\s*=/i.test(html), false);
  });
});
