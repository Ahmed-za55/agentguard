import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { JUDGE_TOUR_STEPS, createJudgeTour } from "../site/js/tour.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, "..", "dist");

test("v9 Sprint 25 1-Click 60s Interactive Judge Tour", async (t) => {
  await t.test("JUDGE_TOUR_STEPS has 4 well-formed steps covering all 4 workspace tabs", () => {
    assert.equal(JUDGE_TOUR_STEPS.length, 4);
    const tabs = JUDGE_TOUR_STEPS.map((s) => s.tabId);
    assert.deepEqual(tabs, ["tab-crypto", "tab-topology", "tab-overview", "tab-offense"]);
    for (const step of JUDGE_TOUR_STEPS) {
      assert.ok(step.title && step.callout);
    }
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
