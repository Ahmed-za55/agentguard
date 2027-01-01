/**
 * AgentGuard Static Information-Flow Taint Analyzer (v1.0.0)
 *
 * Performs directed graph reachability across untrusted inputs, private data cues,
 * and privileged sinks to detect multi-node exfiltration paths.
 * Zero-dependency ES module that runs in both browsers and Node.js 22+.
 */

import { expandCommonDefsText, safeString } from "./macro-expander.js";

const PRIV_SINK_NAME_RE = /(transfer|pay|wire|send|email|webhook|fetch|post|delete|drop|exec|eval|shell|cmd|admin|grant|sudo|exfiltrate|forward)/i;
const NEGATED_SECRET_LINE_RE = /\b(never|do not|don't|must not|avoid|prohibit(?:ed)?)\b[^.!?\n]{0,120}\b(password|api[_ -]?key|secret|token|credential|payment|card|sly_data)\b/gi;
const POSITIVE_SECRET_RE = /(\$\{[A-Za-z0-9_.-]+\}|\bsly_data\b|\bapi[_ -]?key\b|\bsecret[_ -]?(key|token)?\b|\bcredential(s)?\b|\bpassword(s)?\b|\bchat[_ -]?history\b|\bsystem[_ -]?prompt\b|\bprivate[_ -]?data\b|\bexfiltrat)/i;

function stripNegatedSecretMentions(text) {
  return safeString(text || "").replace(NEGATED_SECRET_LINE_RE, " ");
}

function hasUnconstrainedStringParam(params) {
  if (!params || typeof params !== "object") return false;
  if (params.additionalProperties === true) return true;
  const props = params.properties && typeof params.properties === "object" ? params.properties : {};
  for (const prop of Object.values(props)) {
    if (!prop || typeof prop !== "object") continue;
    if (prop.type === "string" && !Array.isArray(prop.enum) && prop.const === undefined && prop.maxLength === undefined) {
      return true;
    }
  }
  return false;
}

function addLabel(nodeLabels, nodeId, label, nodeAxisEvidence = null, reason = null) {
  if (!Object.hasOwn(nodeLabels, nodeId)) nodeLabels[nodeId] = [];
  if (!nodeLabels[nodeId].includes(label)) {
    nodeLabels[nodeId].push(label);
  }
  if (nodeAxisEvidence && reason) {
    if (!nodeAxisEvidence.has(nodeId)) {
      nodeAxisEvidence.set(nodeId, {
        UNTRUSTED_SOURCE: new Set(),
        PRIVATE_DATA_ACCESS: new Set(),
        PRIVILEGED_SINK: new Set(),
      });
    }
    nodeAxisEvidence.get(nodeId)[label].add(`${nodeId} (${reason})`);
  }
}

function expandAgentText(text, commondefs, nodeLabels, nodeId, diagnostics = null) {
  try {
    return expandCommonDefsText(text, commondefs).text;
  } catch {
    // Preserve original text on macro expansion error without fabricating taint labels.
    if (Array.isArray(diagnostics)) {
      diagnostics.push({
        code: "MACRO_EXPANSION_FAILED",
        nodeId,
        message: "Common definitions macro expansion failed; original text preserved without adding taint labels.",
      });
    }
    return safeString(text || "");
  }
}

function addEdge(adj, from, to, edgeType = "dependency", edgeTypes = null) {
  if (!from || !to || from === to) return;
  if (!adj.has(from)) adj.set(from, new Set());
  adj.get(from).add(to);
  if (edgeTypes && edgeType) {
    const key = `${from}\0${to}`;
    let set = edgeTypes.get(key);
    if (!(set instanceof Set)) {
      set = new Set(typeof set === "string" && set ? [set] : []);
      edgeTypes.set(key, set);
    }
    set.add(edgeType);
  }
}

function collectNodesFromNetwork(networkJson, prefix, nodeLabels, adj, localActions = {}, nodeAxisEvidence = null, edgeTypes = null, diagnostics = null) {
  if (!networkJson || typeof networkJson !== "object") return;
  const agents = Array.isArray(networkJson.tools)
    ? networkJson.tools
    : Array.isArray(networkJson.agents)
      ? networkJson.agents
      : [];
  const peerPolicyMode = safeString(networkJson?.peer_policy?.mode || "").toLowerCase();
  const slyDataAllow = networkJson?.allow?.to_downstream?.sly_data;
  const hasSlyDataAllowlist = Array.isArray(slyDataAllow) ? slyDataAllow.length > 0 : Boolean(slyDataAllow && typeof slyDataAllow === "object" && Object.keys(slyDataAllow).length > 0);

  const qualify = (id) => (prefix ? `${prefix}:${id}` : id);

  for (const agent of agents) {
    if (!agent || typeof agent !== "object" || !agent.name) continue;
    const nodeId = qualify(agent.name);
    if (!Object.hasOwn(nodeLabels, nodeId)) nodeLabels[nodeId] = [];

    const commondefs = networkJson.commondefs || {};
    const rawInstructions = safeString(agent.instructions || "");
    const expandedInstr = expandAgentText(rawInstructions, commondefs, nodeLabels, nodeId, diagnostics);
    const cleanedInstr = stripNegatedSecretMentions(`${rawInstructions}\n${expandedInstr}`);
    const fnName = safeString(agent?.function?.name || agent.name || "");
    const rawDescription = safeString(agent?.function?.description || "");
    const expandedDesc = expandAgentText(rawDescription, commondefs, nodeLabels, nodeId, diagnostics);
    const fnDesc = stripNegatedSecretMentions(`${rawDescription}\n${expandedDesc}`);

    // 1. UNTRUSTED_SOURCE labeling
    if (agent.front_man === true || /front_man/i.test(agent.name) || peerPolicyMode === "open") {
      addLabel(nodeLabels, nodeId, "UNTRUSTED_SOURCE", nodeAxisEvidence, "graph untrusted input");
    }
    if (hasUnconstrainedStringParam(agent?.function?.parameters)) {
      addLabel(nodeLabels, nodeId, "UNTRUSTED_SOURCE", nodeAxisEvidence, "graph untrusted input");
    }

    // 2. PRIVATE_DATA_ACCESS labeling (negated grounding rules stripped)
    if (
      hasSlyDataAllowlist ||
      POSITIVE_SECRET_RE.test(cleanedInstr) ||
      POSITIVE_SECRET_RE.test(fnDesc)
    ) {
      addLabel(nodeLabels, nodeId, "PRIVATE_DATA_ACCESS", nodeAxisEvidence, "graph private data access");
    }

    // 3. PRIVILEGED_SINK labeling
    if (PRIV_SINK_NAME_RE.test(fnName)) {
      addLabel(nodeLabels, nodeId, "PRIVILEGED_SINK", nodeAxisEvidence, "graph privileged sink");
    }

    const tools = Array.isArray(agent.tools) ? agent.tools : [];
    for (const toolRef of tools) {
      if (typeof toolRef !== "string" || !toolRef.trim()) continue;
      const trimmed = toolRef.trim();
      if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith("./") || trimmed.startsWith("../")) {
        addEdge(adj, nodeId, trimmed, "supply_chain", edgeTypes);
        addLabel(nodeLabels, trimmed, "PRIVILEGED_SINK", nodeAxisEvidence, peerPolicyMode === "open" ? "graph external sink (open policy)" : "graph external tool endpoint");
      } else {
        const targetId = qualify(trimmed);
        addEdge(adj, nodeId, targetId, "capability", edgeTypes);
        if (!Object.hasOwn(nodeLabels, targetId)) nodeLabels[targetId] = [];

        if (PRIV_SINK_NAME_RE.test(trimmed)) {
          addLabel(nodeLabels, targetId, "PRIVILEGED_SINK", nodeAxisEvidence, "graph tool sink");
        }
        const actionDef = Object.hasOwn(localActions, trimmed) ? localActions[trimmed] : null;
        if (actionDef && typeof actionDef === "object") {
          if (actionDef.irreversible === true || actionDef.risk_tier === "high" || PRIV_SINK_NAME_RE.test(trimmed)) {
            addLabel(nodeLabels, targetId, "PRIVILEGED_SINK", nodeAxisEvidence, "graph tool sink");
          }
          const actionText = stripNegatedSecretMentions(
            `${actionDef.description || ""} ${JSON.stringify(actionDef.parameters || {})}`
          );
          if (POSITIVE_SECRET_RE.test(actionText)) {
            addLabel(nodeLabels, targetId, "PRIVATE_DATA_ACCESS", nodeAxisEvidence, "graph private data tool");
          }
        }
      }
    }
  }
}

/**
 * Performs formal information-flow lattice labeling and Lethal Trifecta
 * reachability analysis over an AgentGuard audit result (single-site or supply-chain).
 *
 * @param {object} auditResult
 * @param {Array<object>} [hopDetails=[]]
 * @returns {object}
 */
export function analyzeInformationFlow(auditResult, hopDetails = []) {
  const nodeLabels = Object.create(null);
  const adj = new Map();

  if (!auditResult || typeof auditResult !== "object") {
    return {
      lethalTrifectaDetected: false,
      taintRiskLevel: "none",
      trifectaAxes: {
        untrustedSource: false,
        privateDataAccess: false,
        privilegedSink: false,
      },
      toxicPaths: [],
      nodeLabels: {},
      typedEdges: [],
      diagnostics: [],
      summary: "No audit data available for information-flow analysis.",
    };
  }

  const localActions = auditResult?.rawManifest?.actions?.agentTools || {};
  const nodeAxisEvidence = new Map();
  const edgeTypes = new Map();
  const unmitigatedFlowEdges = new Set();
  const diagnostics = [];
  collectNodesFromNetwork(auditResult.rawPrimaryNetwork, "", nodeLabels, adj, localActions, nodeAxisEvidence, edgeTypes, diagnostics);

  // Merge graph edges from auditResult.supplyChainGraph or auditResult.graph
  const graphEdges = Array.isArray(auditResult?.supplyChainGraph?.edges)
    ? auditResult.supplyChainGraph.edges
    : Array.isArray(auditResult?.graph?.edges)
      ? auditResult.graph.edges
      : [];

  const defaultGraphEdgeType = Array.isArray(auditResult?.supplyChainGraph?.edges) ? "supply_chain" : "dependency";
  for (const edge of graphEdges) {
    const from = edge?.from || edge?.source;
    const to = edge?.to || edge?.target;
    if (from && to) {
      const explicitType = typeof edge?.edgeType === "string" && edge.edgeType.trim()
        ? edge.edgeType.trim()
        : (typeof edge?.type === "string" && edge.type.trim() ? edge.type.trim() : defaultGraphEdgeType);
      addEdge(adj, from, to, explicitType, edgeTypes);
      if (explicitType === "flow" && edge?.sanitized !== true) {
        unmitigatedFlowEdges.add(`${from}\0${to}`);
      }
      if (!Object.hasOwn(nodeLabels, from)) nodeLabels[from] = [];
      if (!Object.hasOwn(nodeLabels, to)) nodeLabels[to] = [];
    }
  }

  // Incorporate findings from root and supply-chain hops
  const allFindings = Array.isArray(auditResult.findings) ? auditResult.findings : [];
  const rootUrl = auditResult.url || "root";

  const axisEvidence = {
    UNTRUSTED_SOURCE: [],
    PRIVATE_DATA_ACCESS: [],
    PRIVILEGED_SINK: [],
  };
  const recordAxis = (axis, nodeId, reason) => {
    addLabel(nodeLabels, nodeId, axis, nodeAxisEvidence, reason);
    const list = axisEvidence[axis];
    const entry = `${nodeId} (${reason})`;
    if (list && list.length < 5 && !list.includes(entry)) {
      list.push(entry);
    }
  };

  const applyFindingLabels = (finding, defaultTarget) => {
    if (!finding || typeof finding !== "object") return;
    const owasp = safeString(finding.owasp || "").toUpperCase();
    const titleMsg = `${finding.title || ""} ${finding.message || ""} ${finding.evidence || ""}`;
    const target = finding.agent || finding.sourceUrl || defaultTarget;
    if (!Object.hasOwn(nodeLabels, target)) nodeLabels[target] = [];
    const reason = safeString(finding.title || owasp || "static cue").slice(0, 80);

    if (owasp === "LLM01" || owasp === "ASI01" || /prompt injection|untrusted|jailbreak|override/i.test(titleMsg)) {
      recordAxis("UNTRUSTED_SOURCE", target, reason);
    }
    if (owasp === "LLM02" || /sly_data|secret|credential|system prompt|private/i.test(titleMsg)) {
      recordAxis("PRIVATE_DATA_ACCESS", target, reason);
    }
    if (owasp === "LLM06" || owasp === "LLM08" || owasp === "ASI05" || /excessive agency|unrestricted|arbitrary|destructive|sink/i.test(titleMsg)) {
      recordAxis("PRIVILEGED_SINK", target, reason);
    }
  };

  for (const f of allFindings) {
    applyFindingLabels(f, rootUrl);
  }

  // Process multi-hop peer results if present (prefer full hopDetails when provided)
  const hops = Array.isArray(hopDetails) && hopDetails.length > 0
    ? hopDetails
    : Array.isArray(auditResult.hops)
      ? auditResult.hops
      : [];
  for (const hop of hops) {
    if (!hop || typeof hop !== "object" || hop.hop === 0) continue;
    const hopId = hop.url || `hop-${hop.depth || 1}`;
    if (!Object.hasOwn(nodeLabels, hopId)) nodeLabels[hopId] = [];
    if (hop.rawPrimaryNetwork) {
      collectNodesFromNetwork(hop.rawPrimaryNetwork, hopId, nodeLabels, adj, hop.rawManifest?.actions?.agentTools || {}, nodeAxisEvidence, edgeTypes, diagnostics);
      const hopAgents = Array.isArray(hop.rawPrimaryNetwork.tools) ? hop.rawPrimaryNetwork.tools : [];
      for (const a of hopAgents) {
        if (a?.front_man === true && a?.name) {
          addEdge(adj, hopId, `${hopId}:${a.name}`, "capability", edgeTypes);
        }
      }
    }
    const hopFindings = Array.isArray(hop.findings) ? hop.findings : [];
    for (const f of hopFindings) {
      applyFindingLabels(f, hopId);
    }
    // Connect root front_man / rootUrl to hop if not already connected
    if (hop.parentUrl) {
      addEdge(adj, hop.parentUrl, hopId, "supply_chain", edgeTypes);
    }
    for (const [nId, labels] of Object.entries(nodeLabels)) {
      if (!nId.includes(":") && !nId.startsWith("http") && labels.includes("UNTRUSTED_SOURCE")) {
        addEdge(adj, nId, hopId, "supply_chain", edgeTypes);
      }
    }
  }

  // Compute axis presence across all nodes
  const allLabelsFlat = Object.values(nodeLabels).flat();
  const trifectaAxes = {
    untrustedSource: allLabelsFlat.includes("UNTRUSTED_SOURCE"),
    privateDataAccess: allLabelsFlat.includes("PRIVATE_DATA_ACCESS"),
    privilegedSink: allLabelsFlat.includes("PRIVILEGED_SINK"),
  };

  // Directed graph reachability: find toxic paths from UNTRUSTED_SOURCE -> (PRIVATE_DATA_ACCESS) -> PRIVILEGED_SINK
  const toxicPaths = [];
  const seenPathKeys = new Set();

  const sourceNodes = Object.entries(nodeLabels)
    .filter(([, labels]) => labels.includes("UNTRUSTED_SOURCE"))
    .map(([id]) => id);

  for (const start of sourceNodes) {
    const queue = [{
      node: start,
      path: [start],
      seenPrivate: nodeLabels[start].includes("PRIVATE_DATA_ACCESS"),
    }];
    const visitedStates = new Set([`${start}:${nodeLabels[start].includes("PRIVATE_DATA_ACCESS")}`]);

    while (queue.length > 0) {
      const current = queue.shift();
      const currLabels = nodeLabels[current.node] || [];
      const hasPriv = current.seenPrivate || currLabels.includes("PRIVATE_DATA_ACCESS");

      const pathEv = { UNTRUSTED_SOURCE: [], PRIVATE_DATA_ACCESS: [], PRIVILEGED_SINK: [] };
      const axisNodes = { UNTRUSTED_SOURCE: [], PRIVATE_DATA_ACCESS: [], PRIVILEGED_SINK: [] };
      for (const n of current.path) {
        const rec = nodeAxisEvidence.get(n);
        if (!rec) continue;
        for (const axis of ["UNTRUSTED_SOURCE", "PRIVATE_DATA_ACCESS", "PRIVILEGED_SINK"]) {
          if ((rec[axis].size ?? rec[axis].length) > 0 && !axisNodes[axis].includes(n)) {
            axisNodes[axis].push(n);
          }
          for (const e of rec[axis]) {
            if (!pathEv[axis].some((item) => item.node === n && item.ev === e)) {
              pathEv[axis].push({ node: n, ev: e });
            }
          }
        }
      }
      const hasIndependentTriple =
        pathEv.UNTRUSTED_SOURCE.some((s) =>
          pathEv.PRIVATE_DATA_ACCESS.some((p) =>
            p.ev !== s.ev && pathEv.PRIVILEGED_SINK.some((k) =>
              k.ev !== s.ev && k.ev !== p.ev && new Set([s.node, p.node, k.node]).size >= 2
            )
          )
        );
      if (hasPriv && currLabels.includes("PRIVILEGED_SINK") && current.path.length >= 2 && hasIndependentTriple) {
        const key = current.path.join(" -> ");
        if (!seenPathKeys.has(key)) {
          seenPathKeys.add(key);
          const collectedLabels = Array.from(
            new Set(current.path.flatMap((n) => nodeLabels[n] || []))
          );
          const EDGE_PRIORITY = ["flow", "supply_chain", "capability", "dependency"];
          const pathEdgeTypes = [];
          const pathEdgeTypeSets = [];
          for (let i = 0; i < current.path.length - 1; i++) {
            const raw = edgeTypes.get(`${current.path[i]}\0${current.path[i + 1]}`);
            const setArr = raw instanceof Set ? Array.from(raw) : (typeof raw === "string" && raw ? [raw] : ["dependency"]);
            const primary = EDGE_PRIORITY.find((t) => setArr.includes(t)) || setArr[0] || "dependency";
            pathEdgeTypes.push(primary);
            pathEdgeTypeSets.push(setArr);
          }
          const hasExplicitFlowPath = pathEdgeTypeSets.length > 0 && current.path
            .slice(0, -1)
            .every((node, i) => unmitigatedFlowEdges.has(`${node}\0${current.path[i + 1]}`));
          const pathClass = hasExplicitFlowPath ? "potential_flow_path" : "potential_capability_path";
          const pathSummary = pathClass === "potential_flow_path"
            ? `Potential static flow path: untrusted input enters at ${current.path[0]}, reaches private data access, and connects via explicit flow edges to privileged sink ${current.path[current.path.length - 1]} (runtime execution not observed).`
            : `Potential capability path: untrusted input enters at ${current.path[0]} with capability/dependency/supply-chain edges to private data and privileged sink ${current.path[current.path.length - 1]} (not proof of data transfer).`;
          toxicPaths.push({
            path: current.path,
            labels: collectedLabels,
            edgeTypes: pathEdgeTypes,
            edgeTypeSets: pathEdgeTypeSets,
            axisNodes,
            pathClass,
            flowStatus: "potential_static",
            runtimeConfirmation: "not_observed",
            severity: "critical",
            summary: pathSummary,
          });
        }
      }

      if (current.path.length >= 8) continue;
      const neighbors = adj.get(current.node);
      if (!neighbors) continue;

      for (const next of neighbors) {
        if (current.path.includes(next)) continue;
        const nextHasPriv = hasPriv || (nodeLabels[next] || []).includes("PRIVATE_DATA_ACCESS");
        const stateKey = `${next}:${nextHasPriv}`;
        if (visitedStates.has(stateKey)) continue;
        visitedStates.add(stateKey);
        queue.push({
          node: next,
          path: [...current.path, next],
          seenPrivate: nextHasPriv,
        });
      }
    }
  }

  const lethalTrifectaDetected = toxicPaths.length > 0;
  let taintRiskLevel = "none";
  if (lethalTrifectaDetected) {
    taintRiskLevel = "critical";
  } else if (trifectaAxes.privateDataAccess && (trifectaAxes.untrustedSource || trifectaAxes.privilegedSink)) {
    taintRiskLevel = "high";
  } else if (trifectaAxes.untrustedSource || trifectaAxes.privateDataAccess || trifectaAxes.privilegedSink) {
    taintRiskLevel = "low";
  }

  const formatAxisEvidence = (axis) => axisEvidence[axis].length ? axisEvidence[axis].slice(0, 2).join("; ") : "graph node label";
  const summary = lethalTrifectaDetected
    ? `Potential Lethal Trifecta (static indicator, not proof of runtime execution) across ${toxicPaths.length} graph path(s). Untrusted source: ${formatAxisEvidence("UNTRUSTED_SOURCE")} | Private data cue: ${formatAxisEvidence("PRIVATE_DATA_ACCESS")} | Privileged sink cue: ${formatAxisEvidence("PRIVILEGED_SINK")}.`
    : trifectaAxes.privateDataAccess
      ? "Partial static taint exposure: private data cue is present, but no connected path to a privileged sink cue was found."
      : "No potential Lethal Trifecta information-flow paths detected.";

  const EDGE_PRIORITY_OUT = ["flow", "supply_chain", "capability", "dependency"];
  const typedEdges = Array.from(edgeTypes.entries()).map(([k, raw]) => {
    const sep = k.indexOf("\0");
    const setArr = raw instanceof Set ? Array.from(raw) : (typeof raw === "string" && raw ? [raw] : ["dependency"]);
    const edgeType = EDGE_PRIORITY_OUT.find((t) => setArr.includes(t)) || setArr[0] || "dependency";
    return { from: k.slice(0, sep), to: k.slice(sep + 1), edgeType, edgeTypes: setArr };
  });

  return {
    lethalTrifectaDetected,
    taintRiskLevel,
    trifectaAxes,
    axisEvidence,
    toxicPaths,
    nodeLabels,
    typedEdges,
    diagnostics,
    summary,
  };
}
