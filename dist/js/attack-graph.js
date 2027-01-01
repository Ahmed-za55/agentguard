/**
 * Copyright (c) 2027 AgentGuard contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Builds evidence-backed, five-stage supply-chain chains from taint-analyzer output.
 */

const STAGES = [
  "untrusted_source",
  "agent",
  "tool",
  "sensitive_permission",
  "potential_impact",
];

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function listedPathNodes(axisNodes, axis, path) {
  const entries = Array.isArray(axisNodes?.[axis]) ? axisNodes[axis] : [];
  return entries.filter((nodeId) => typeof nodeId === "string" && path.includes(nodeId));
}

function findAxisPositions(path, axisNodes) {
  const sources = listedPathNodes(axisNodes, "UNTRUSTED_SOURCE", path);
  const privateNodes = listedPathNodes(axisNodes, "PRIVATE_DATA_ACCESS", path);
  const sinks = listedPathNodes(axisNodes, "PRIVILEGED_SINK", path);

  for (let sourceIndex = 0; sourceIndex < path.length; sourceIndex += 1) {
    if (!sources.includes(path[sourceIndex])) continue;
    for (let privateIndex = sourceIndex; privateIndex < path.length; privateIndex += 1) {
      if (!privateNodes.includes(path[privateIndex])) continue;
      for (let impactIndex = privateIndex; impactIndex < path.length; impactIndex += 1) {
        if (sinks.includes(path[impactIndex])) {
          return { sourceIndex, privateIndex, impactIndex };
        }
      }
    }
  }
  return null;
}

function normalizeEdgeTypes(value) {
  if (Array.isArray(value)) {
    return [...new Set(value.filter((type) => typeof type === "string" && type.length > 0))];
  }
  return typeof value === "string" && value ? [value] : [];
}

function pathEdgeTypes(toxicPath, typedEdges, path) {
  const typedEdgeMap = new Map();
  for (const edge of Array.isArray(typedEdges) ? typedEdges : []) {
    if (!isRecord(edge) || typeof edge.from !== "string" || typeof edge.to !== "string") continue;
    typedEdgeMap.set(`${edge.from}\0${edge.to}`, normalizeEdgeTypes(edge.edgeTypes || edge.edgeType));
  }

  return path.slice(0, -1).map((from, index) => {
    const listed = Array.isArray(toxicPath.edgeTypeSets)
      ? normalizeEdgeTypes(toxicPath.edgeTypeSets[index])
      : normalizeEdgeTypes(toxicPath.edgeTypes?.[index]);
    return listed.length > 0
      ? listed
      : (typedEdgeMap.get(`${from}\0${path[index + 1]}`) || []);
  });
}

function buildBlockingControl(path, edgeSets, positions) {
  const impactNode = path[positions.impactIndex];
  if (/(delete|destroy|wipe|drop|exec|shell|admin|grant|sudo|purge|revoke)/i.test(impactNode)) {
    return "evaluateToolAction";
  }
  if (/(send|email|webhook|fetch|post|forward|exfil|upload|external)/i.test(impactNode)) {
    return "inspectOutgoingRequest";
  }
  if (/^https?:\/\//i.test(path[positions.sourceIndex]) && edgeSets.flat().includes("supply_chain")) {
    return "checkPeerRecall";
  }
  if (edgeSets.some((types) => types.includes("supply_chain") || types.includes("dependency"))) {
    return "verifyPinnedDigest";
  }
  return "inspectPartnerResponse";
}

function evidenceForStage(stage, nodeId, nodeLabels) {
  const labels = Array.isArray(nodeLabels?.[nodeId]) ? nodeLabels[nodeId] : [];
  if (stage === "untrusted_source") {
    return [`Taint analyzer marks ${nodeId} as UNTRUSTED_SOURCE.`];
  }
  if (stage === "sensitive_permission") {
    return [`Taint analyzer marks ${nodeId} as PRIVATE_DATA_ACCESS.`];
  }
  if (stage === "potential_impact") {
    return [`Taint analyzer marks ${nodeId} as PRIVILEGED_SINK; impact is potential, not observed.`];
  }
  const context = labels.length ? ` Existing analyzer labels: ${labels.join(", ")}.` : "";
  return [
    `Graph path includes ${nodeId}; its ${stage} role is inferred from path position, not independently confirmed at runtime.${context}`,
  ];
}

function createChain(taintReport, toxicPath, index) {
  if (!isRecord(toxicPath) || !Array.isArray(toxicPath.path)) return null;
  const path = toxicPath.path;
  if (path.length < 2 || path.some((nodeId) => typeof nodeId !== "string" || nodeId.length === 0)) {
    return null;
  }

  const positions = findAxisPositions(path, toxicPath.axisNodes);
  if (!positions) return null;

  const intermediateIndices = [];
  for (let pathIndex = positions.sourceIndex + 1; pathIndex < positions.privateIndex; pathIndex += 1) {
    intermediateIndices.push(pathIndex);
  }
  const agentIndex = intermediateIndices[0] ?? positions.sourceIndex;
  const toolIndex = intermediateIndices[1] ?? intermediateIndices[0] ?? positions.privateIndex;
  const stageIndices = [
    positions.sourceIndex,
    agentIndex,
    toolIndex,
    positions.privateIndex,
    positions.impactIndex,
  ];
  const edgeSets = pathEdgeTypes(toxicPath, taintReport.typedEdges, path);
  const sanitizedFlow = toxicPath.pathClass !== "potential_flow_path" &&
    edgeSets.length > 0 &&
    edgeSets.every((types) => types.length === 1 && types[0] === "flow");
  const mitigated = toxicPath.mitigated === true || sanitizedFlow;
  const observedFlow = toxicPath.runtimeConfirmation === "observed" &&
    (toxicPath.flowStatus === "confirmed" || toxicPath.flowStatus === "observed") &&
    toxicPath.pathClass === "potential_flow_path" &&
    edgeSets.length > 0 &&
    edgeSets.every((types) => types.includes("flow")) &&
    !mitigated;

  const hops = stageIndices.map((pathIndex, stageIndex) => {
    const nextPathIndex = stageIndices[stageIndex + 1];
    const edgeTypes = nextPathIndex === undefined || nextPathIndex <= pathIndex
      ? []
      : [...new Set(edgeSets.slice(pathIndex, nextPathIndex))].flat();
    return {
      stage: STAGES[stageIndex],
      nodeId: path[pathIndex],
      label: `${STAGES[stageIndex].replaceAll("_", " ")}: ${path[pathIndex]}`,
      evidence: evidenceForStage(STAGES[stageIndex], path[pathIndex], taintReport.nodeLabels),
      edgeTypes: [...new Set(edgeTypes)],
    };
  });

  return {
    chainId: `attack-chain-${index + 1}:${path.join("->")}`,
    severity: typeof toxicPath.severity === "string"
      ? toxicPath.severity
      : (typeof taintReport.taintRiskLevel === "string" ? taintReport.taintRiskLevel : "unknown"),
    confidence: observedFlow ? "proven_flow" : "potential_exposure",
    hops,
    blockingControl: buildBlockingControl(path, edgeSets, positions),
    mitigated,
  };
}

/**
 * Convert analyzeInformationFlow() output into ordered, evidence-backed chains.
 * Static flow paths remain potential exposures unless the report explicitly records
 * observed runtime flow; sanitized-only flow edges are returned as mitigated.
 *
 * @param {object} taintReport Result from the AgentGuard taint analyzer.
 * @param {object} [options] Reserved for future chain presentation options.
 * @returns {Array<object>}
 */
export function buildSupplyChainAttackChains(taintReport, options = {}) {
  void options;
  if (!isRecord(taintReport) || !Array.isArray(taintReport.toxicPaths)) return [];
  return taintReport.toxicPaths
    .map((toxicPath, index) => createChain(taintReport, toxicPath, index))
    .filter((chain) => chain !== null);
}

export function renderSupplyChainAttackChainCards(container, taintReport) {
  if (!container) return [];
  const chains = buildSupplyChainAttackChains(taintReport);
  if (chains.length === 0) {
    clearSupplyChainAttackChainCards(container);
    return chains;
  }

  container.innerHTML = chains.map((chain) => {
    const hops = chain.hops.map((hop, index) => {
      const evidence = hop.evidence
        .map((snippet) => `<p class="attack-chain-evidence">${escapeHtml(snippet)}</p>`)
        .join("");
      return `<li class="attack-chain-hop"><span class="attack-chain-stage">${escapeHtml(hop.stage)}</span><strong>${escapeHtml(hop.nodeId)}</strong>${evidence}${index < chain.hops.length - 1 ? '<span class="attack-chain-arrow" aria-hidden="true">&rarr;</span>' : ""}</li>`;
    }).join("");
    const confidenceLabel = chain.confidence === "proven_flow" ? "proven_flow" : "potential_exposure";
    return `<article class="attack-chain-card"><header class="attack-chain-card-header"><strong>Supply-chain attack chain</strong><span class="attack-chain-badge ${confidenceLabel}">${confidenceLabel}</span>${chain.mitigated ? '<span class="attack-chain-badge mitigated">mitigated</span>' : ""}</header><ol class="attack-chain-stages">${hops}</ol><p class="attack-chain-control"><strong>Blocking control:</strong> <code>${escapeHtml(chain.blockingControl)}</code></p></article>`;
  }).join("");
  container.classList.remove("hidden");
  return chains;
}

export function clearSupplyChainAttackChainCards(container) {
  if (!container) return;
  container.innerHTML = "";
  container.classList.add("hidden");
}
