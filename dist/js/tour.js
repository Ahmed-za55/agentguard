/**
 * AgentGuard 1-Click 60s Interactive Judge Tour (v9 — Sprint 25)
 *
 * Guides hackathon judges through findings, supply-chain, runtime enforcement,
 * and cryptographic evidence across all 4 Workspace Tabs.
 * Zero dependencies; works in both browsers and Node.js 22+.
 */

export const JUDGE_TOUR_STEPS = [
  {
    id: "step-1",
    stepNumber: 1,
    tabId: "tab-overview",
    preset: "trap-agent",
    maxDepth: 1,
    title: "1. Findings & Scope",
    callout:
      "Reviews QuickDeal findings and the three-layer scope banner: static audit, SDK-routed inspection, and explicit enforcement boundaries. No API key required.",
    actions: ["audit", "switchTab"],
  },
  {
    id: "step-2",
    stepNumber: 2,
    tabId: "tab-topology",
    preset: null,
    maxDepth: null,
    title: "2. 5-Stage Supply-Chain Attack Graph",
    callout:
      "Traces untrusted source → agent → tool → sensitive permission → potential impact, with per-hop evidence, confidence, mitigation status, and the exact blocking control.",
    actions: ["switchTab"],
  },
  {
    id: "step-3",
    stepNumber: 3,
    tabId: "tab-offense",
    preset: null,
    maxDepth: null,
    title: "3. Active Offense & Runtime SDK Block",
    callout:
      "Runs no-key red-team and fuzz simulations, then sends a simulated hostile payload through agentguard-gate.js inspectRequest() to show its DENY verdict. No external request is sent.",
    actions: ["switchTab", "runRuntimeSdkBlock", "runRedTeamSim", "runFuzzSim", "loadXrayAttack"],
  },
  {
    id: "step-4",
    stepNumber: 4,
    tabId: "tab-crypto",
    preset: "clean-agent",
    maxDepth: 1,
    title: "4. Verifiable Crypto Evidence",
    callout:
      "Audits NovaBio, verifies its W3C did:web identity and ECDSA P-256 evidence, and anchors the result into the RFC 6962 Merkle Tree Log.",
    actions: ["audit", "switchTab", "appendMerkle"],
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
      if (step.actions.includes("runRuntimeSdkBlock") && callbacks.runRuntimeSdkBlock) {
        await callbacks.runRuntimeSdkBlock();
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
