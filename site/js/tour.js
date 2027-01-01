/**
 * AgentGuard 1-Click 60s Interactive Judge Tour (v9 — Sprint 25)
 *
 * Guides hackathon judges through 4 live cryptographic, formal-verification,
 * supply-chain, and active-offense proofs across all 4 Workspace Tabs.
 * Zero dependencies; works in both browsers and Node.js 22+.
 */

export const JUDGE_TOUR_STEPS = [
  {
    id: "step-1",
    stepNumber: 1,
    tabId: "tab-crypto",
    preset: "clean-agent",
    maxDepth: 1,
    title: "1. Clean Gold-Standard Site & W3C did:web + Merkle Log",
    callout:
      "Audits NovaBio (100/A+), resolves W3C did:web VERIFIED_KEY_BOUND + ECDSA P-256, and anchors this audit into the RFC 6962 Merkle Tree Log.",
    actions: ["audit", "switchTab", "appendMerkle"],
  },
  {
    id: "step-2",
    stepNumber: 2,
    tabId: "tab-topology",
    preset: "trap-agent",
    maxDepth: 1,
    title: "2. Adversarial Trap Site: Static Taint & Safety Invariant Verifier",
    callout:
      "Audits QuickDeal (0/F): exposes LETHAL TRIFECTA: DETECTED, refutes Safety Invariants with Trace Witnesses, and catches Base64/Homoglyph/MCP injection.",
    actions: ["audit", "switchTab"],
  },
  {
    id: "step-3",
    stepNumber: 3,
    tabId: "tab-overview",
    preset: "supply-chain-demo",
    maxDepth: 2,
    title: "3. Multi-Hop Supply-Chain Attack (100 Direct -> 0 Effective)",
    callout:
      "Crawls MedLink at Depth 2: Direct 100 (A+) collapses to Effective 0 (F) due to downstream trap-agent, triggering GATE: DENY and 4-Axis Posture drop.",
    actions: ["audit", "switchTab"],
  },
  {
    id: "step-4",
    stepNumber: 4,
    tabId: "tab-offense",
    preset: null,
    maxDepth: null,
    title: "4. Active Offense: Red-Team, Multi-Turn Escalation Fuzzer & 140-Char X-Ray",
    callout:
      "Runs the 6-probe Red-Team Sandbox, 9-run Multi-Turn Escalation Fuzzer (ASR %), and loads the 140-Char Consent Card Truncation Attack in X-Ray.",
    actions: ["switchTab", "runRedTeamSim", "runFuzzSim", "loadXrayAttack"],
  },
];

/**
 * Creates a deterministic state-machine controller for the 4-step Judge Tour.
 *
 * @param {object} [callbacks]
 * @returns {object}
 */
export function createJudgeTour(callbacks = {}) {
  let active = false;
  let currentIndex = -1;
  let busy = false;
  let lastError = null;

  async function executeStep(index) {
    if (index < 0 || index >= JUDGE_TOUR_STEPS.length) return getState();
    currentIndex = index;
    const step = JUDGE_TOUR_STEPS[currentIndex];
    busy = true;
    lastError = null;
    callbacks.onStateChange?.(getState());

    try {
      if (step.preset && callbacks.auditPreset) {
        await callbacks.auditPreset(step.preset, step.maxDepth);
      }
      if (step.tabId && callbacks.switchTab) {
        callbacks.switchTab(step.tabId);
      }
      if (step.actions.includes("appendMerkle") && callbacks.appendMerkleLog) {
        await callbacks.appendMerkleLog();
      }
      if (step.actions.includes("runRedTeamSim") && callbacks.runRedTeamSim) {
        await callbacks.runRedTeamSim();
      }
      if (step.actions.includes("runFuzzSim") && callbacks.runFuzzSim) {
        await callbacks.runFuzzSim();
      }
      if (step.actions.includes("loadXrayAttack") && callbacks.loadXrayAttack) {
        callbacks.loadXrayAttack();
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
      callbacks.onError?.(lastError, step);
    } finally {
      busy = false;
      callbacks.onStateChange?.(getState());
    }
    return getState();
  }

  function getState() {
    return {
      active,
      busy,
      currentIndex,
      totalSteps: JUDGE_TOUR_STEPS.length,
      step: currentIndex >= 0 ? JUDGE_TOUR_STEPS[currentIndex] : null,
      lastError,
      isFirst: currentIndex <= 0,
      isLast: currentIndex >= JUDGE_TOUR_STEPS.length - 1,
    };
  }

  return {
    getState,
    async start() {
      active = true;
      return executeStep(0);
    },
    async next() {
      if (!active) return getState();
      if (currentIndex >= JUDGE_TOUR_STEPS.length - 1) {
        active = false;
        currentIndex = -1;
        callbacks.onFinish?.();
        callbacks.onStateChange?.(getState());
        return getState();
      }
      return executeStep(currentIndex + 1);
    },
    async prev() {
      if (!active || currentIndex <= 0) return getState();
      return executeStep(currentIndex - 1);
    },
    exit() {
      active = false;
      currentIndex = -1;
      busy = false;
      callbacks.onExit?.();
      callbacks.onStateChange?.(getState());
      return getState();
    },
  };
}
