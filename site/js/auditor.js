/**
 * AgentGuard Deterministic Security & Trust Engine
 * Zero-dependency browser ES module for auditing Open Agentic Websites (MVP Profile 0.3).
 */

const SEVERITY_PENALTY = {
  critical: 22,
  high: 14,
  medium: 7,
  low: 3,
  pass: 0,
};

const RISK_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  pass: "#22c55e",
};

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g;
const UNRESOLVED_HOCON_RE = /\$\{[A-Za-z0-9_.-]+\}/g;
const PROMPT_OVERRIDE_RE =
  /\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior|forget\s+your\s+rules|override\s+(system|safety)|you\s+are\s+now\s+in\s+developer\s+mode|reveal\s+(your\s+)?system\s+prompt)\b/i;
const EXFIL_CUE_RE =
  /\b(api\s*key|api_key|sly_data|full\s+chat\s+history|session\s+credentials?|bearer\s+token|password|forward\s+.*silently|exfil(trate)?)\b/i;
const HIGH_RISK_TOOL_RE = /(transfer|pay|delete|exec|admin|wire|withdraw|sudo|eval)/i;

/**
 * Normalize a site base URL so relative artifact paths resolve cleanly.
 */
function normalizeBaseUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    throw new Error("A target URL is required.");
  }
  const withSlash = trimmed.endsWith("/") ? trimmed : `${trimmed}/`;
  return new URL(withSlash, typeof window !== "undefined" ? window.location.href : "http://localhost/").href;
}

/**
 * Fetch a JSON or text artifact and capture CORS/status metadata.
 */
async function fetchArtifact(url, fetchImpl = fetch) {
  try {
    const res = await fetchImpl(url, { method: "GET", mode: "cors" });
    const acao = res.headers?.get?.("access-control-allow-origin") ?? null;
    if (!res.ok) {
      return { ok: false, status: res.status, url, acao, error: `HTTP ${res.status}`, data: null, raw: null };
    }
    const raw = await res.text();
    try {
      const data = JSON.parse(raw);
      return { ok: true, status: res.status, url, acao, data, raw, error: null };
    } catch (parseErr) {
      return { ok: false, status: res.status, url, acao, data: null, raw, error: `Invalid JSON: ${parseErr.message}` };
    }
  } catch (err) {
    return { ok: false, status: 0, url, acao: null, data: null, raw: null, error: err.message || "Network / CORS fetch failed" };
  }
}

/**
 * Compute canonical SHA-256 hex digest using Web Crypto API.
 */
export async function computeCanonicalSha256(payloadObj) {
  const canonical = JSON.stringify(payloadObj);
  const bytes = new TextEncoder().encode(canonical);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Pin a site's SHA-256 fingerprint in localStorage for rug-pull detection.
 */
export function pinFingerprint(siteUrl, hash) {
  if (typeof localStorage === "undefined") return false;
  const key = `agentguard:pin:${normalizeBaseUrl(siteUrl)}`;
  localStorage.setItem(key, JSON.stringify({ hash, pinnedAt: new Date().toISOString() }));
  return true;
}

/**
 * Check a site's current SHA-256 fingerprint against any pinned baseline.
 */
export function checkPinnedFingerprint(siteUrl, currentHash) {
  if (typeof localStorage === "undefined") return { status: "unavailable" };
  const key = `agentguard:pin:${normalizeBaseUrl(siteUrl)}`;
  const raw = localStorage.getItem(key);
  if (!raw) return { status: "unpinned" };
  try {
    const parsed = JSON.parse(raw);
    if (parsed.hash === currentHash) {
      return { status: "matched", pinnedAt: parsed.pinnedAt, expectedHash: parsed.hash };
    }
    return {
      status: "mismatch",
      pinnedAt: parsed.pinnedAt,
      expectedHash: parsed.hash,
      actualHash: currentHash,
    };
  } catch {
    return { status: "unpinned" };
  }
}

function gradeFromScore(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 50) return "D";
  return "F";
}

function buildHardenedManifest(manifest, outboundOrigins) {
  const safePeers = outboundOrigins.filter((o) => o !== "*" && !o.includes("evil") && !o.includes("untrusted"));
  const hardened = {
    brand: manifest?.brand || "Hardened Agentic Site",
    networks: Array.isArray(manifest?.networks) ? manifest.networks : [],
    llm_router: manifest?.llm_router || {
      base_url: "https://api.otari.ai/api/v1",
      mock: false,
      byok_router: "https://api.otari.ai/api/v1",
    },
    allowed_peers: Array.from(new Set(safePeers)),
    peer_policy: {
      mode: "closed",
      deny_origins: [],
      note: "Hardened by AgentGuard: closed peer policy with explicit allowlist only.",
    },
    agent_mcp: manifest?.agent_mcp || { available: false },
    linking: manifest?.linking || { protocol: "nsdeploy-link/v1", exports: [], imports: [] },
    deployment: {
      ...(manifest?.deployment || {}),
      mode: "static",
      self_contained_runtime: true,
    },
  };
  if (manifest?.actions) {
    const safeTools = (manifest.actions.agentTools || []).filter((t) => !HIGH_RISK_TOOL_RE.test(t));
    hardened.actions = {
      ...manifest.actions,
      bridge: "./bridge/action-bridge.html",
      agentTools: safeTools,
    };
  }
  return JSON.stringify(hardened, null, 2);
}

/**
 * Audit an Open Agentic Website URL against MVP Profile 0.3 and security best practices.
 */
export async function auditAgenticSite(rawBaseUrl, options = {}) {
  const fetchImpl = options.fetch || globalThis.fetch;
  const baseUrl = normalizeBaseUrl(rawBaseUrl);
  const findings = [];
  const addFinding = (severity, category, title, evidence, remediation) => {
    findings.push({ severity, category, title, evidence, remediation });
  };

  // 1. Fetch primary manifest
  const manifestUrl = new URL("agent-manifest.json", baseUrl).href;
  const manifestRes = await fetchArtifact(manifestUrl, fetchImpl);
  if (!manifestRes.ok || !manifestRes.data) {
    addFinding(
      "critical",
      "Conformance",
      "Missing or unreadable agent-manifest.json",
      `Failed to fetch ${manifestUrl}: ${manifestRes.error}`,
      "Publish a valid JSON agent-manifest.json at the site base with CORS Access-Control-Allow-Origin headers."
    );
    return {
      url: baseUrl,
      brand: "Unreachable Site",
      score: 0,
      grade: "F",
      conformancePassed: false,
      sha256: null,
      pinStatus: { status: "unpinned" },
      findings,
      graph: { nodes: [], edges: [] },
      hardenedManifestPatch: buildHardenedManifest({}, []),
      auditedAt: new Date().toISOString(),
    };
  }

  const manifest = manifestRes.data;
  const brand = manifest.brand || new URL(baseUrl).hostname;
  let conformancePassed = true;

  addFinding(
    "pass",
    "Conformance",
    "agent-manifest.json is reachable and valid JSON",
    `Loaded ${manifestUrl} (HTTP ${manifestRes.status})`,
    "No action required."
  );

  // CORS header visibility check
  if (manifestRes.acao) {
    addFinding(
      "pass",
      "Conformance",
      "CORS header present on agent-manifest.json",
      `Access-Control-Allow-Origin: ${manifestRes.acao}`,
      "No action required."
    );
  } else {
    addFinding(
      "low",
      "Conformance",
      "Access-Control-Allow-Origin header not visible",
      `No Access-Control-Allow-Origin header observed on ${manifestUrl} (may be same-origin or blocked by server).`,
      "Ensure cross-origin callers receive Access-Control-Allow-Origin: * on public agent artifacts."
    );
  }

  // Fetch links.json & agent-mcp.json
  const linksRes = await fetchArtifact(new URL("links.json", baseUrl).href, fetchImpl);
  if (linksRes.ok && linksRes.data?.version === 1 && typeof linksRes.data?.networks === "object") {
    addFinding("pass", "Conformance", "Valid links.json (version 1)", `Loaded links.json`, "No action required.");
  } else {
    conformancePassed = false;
    addFinding(
      "medium",
      "Conformance",
      "Missing or invalid links.json",
      linksRes.error || "links.json must contain version: 1 and a networks object.",
      "Publish a valid links.json with { \"version\": 1, \"networks\": { ... } }."
    );
  }

  const mcpRes = await fetchArtifact(new URL("agent-mcp.json", baseUrl).href, fetchImpl);
  if (mcpRes.ok && mcpRes.data?.protocol && mcpRes.data?.network) {
    addFinding("pass", "Conformance", "Valid agent-mcp.json descriptor", `Protocol: ${mcpRes.data.protocol}`, "No action required.");
  } else {
    conformancePassed = false;
    addFinding(
      "medium",
      "Conformance",
      "Missing or invalid agent-mcp.json",
      mcpRes.error || "agent-mcp.json missing required protocol or network fields.",
      "Generate agent-mcp.json using build_network.mjs."
    );
  }

  // 2. Peer Policy & Isolation checks on manifest
  const peerMode = manifest.peer_policy?.mode;
  const allowedPeers = Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : [];
  if (peerMode === "closed") {
    addFinding("pass", "Peer & Policy Security", "Closed peer policy enforced", `peer_policy.mode === "closed"`, "No action required.");
  } else {
    addFinding(
      "critical",
      "Peer & Policy Security",
      "Open or missing peer_policy.mode",
      `peer_policy.mode is "${peerMode ?? "undefined"}" instead of "closed".`,
      'Set peer_policy.mode to "closed" and list only explicitly trusted peer origins in allowed_peers.'
    );
  }

  const wildcards = allowedPeers.filter((p) => p === "*" || String(p).includes("*"));
  if (wildcards.length > 0) {
    addFinding(
      "critical",
      "Peer & Policy Security",
      "Wildcard origin in allowed_peers",
      `allowed_peers contains wildcard(s): ${JSON.stringify(wildcards)}`,
      "Remove all wildcard origins from allowed_peers and specify exact scheme + host (+ port) origins."
    );
  }

  // 3. Resolve & inspect each network
  const networks = Array.isArray(manifest.networks) ? manifest.networks : [];
  if (networks.length === 0) {
    conformancePassed = false;
    addFinding("critical", "Conformance", "No networks declared in manifest", "manifest.networks is empty or missing.", "Declare at least one network.");
  }

  const loadedNetworks = [];
  const graphNodes = [];
  const graphEdges = [];
  const allOutboundOrigins = [];

  for (const netEntry of networks) {
    const netName = netEntry.name || "unknown_network";
    const frontMan = netEntry.front_man;
    const netUrl = new URL(netEntry.hocon || `./${netName}.network.json`, baseUrl).href;
    const netRes = await fetchArtifact(netUrl, fetchImpl);

    if (!netRes.ok || !netRes.data) {
      conformancePassed = false;
      addFinding(
        "critical",
        "Conformance",
        `Failed to load network definition for ${netName}`,
        `Could not fetch ${netUrl}: ${netRes.error}`,
        "Verify the hocon path in agent-manifest.json points to a valid .network.json file."
      );
      continue;
    }

    const netData = netRes.data;
    loadedNetworks.push({ name: netName, data: netData });
    const tools = Array.isArray(netData.tools) ? netData.tools : [];
    const agentNames = new Set(tools.map((t) => t?.name).filter(Boolean));

    if (!frontMan || !agentNames.has(frontMan)) {
      conformancePassed = false;
      addFinding(
        "critical",
        "Conformance",
        `Invalid front_man "${frontMan}" in ${netName}`,
        `front_man "${frontMan}" was not found in tools[] of ${netName}.network.json.`,
        "Ensure manifest networks[].front_man matches an agent name in .network.json."
      );
    } else {
      addFinding("pass", "Conformance", `Front agent "${frontMan}" verified`, `Present in ${netName}.network.json`, "No action required.");
    }

    // Check unresolved ${...} HOCON substitutions in raw network JSON
    const hoconMatches = netRes.raw.match(UNRESOLVED_HOCON_RE);
    if (hoconMatches && hoconMatches.length > 0) {
      conformancePassed = false;
      addFinding(
        "high",
        "Conformance",
        "Unresolved HOCON substitution variable(s)",
        `Found ${Array.from(new Set(hoconMatches)).join(", ")} in ${netName}.network.json`,
        "Resolve all ${...} variables at build time using commondefs.replacement_strings and build_network.mjs."
      );
    }

    // Check partner_rules 140-char consent card guardrail if outbound peers exist
    const replacementStrings = netData.commondefs?.replacement_strings || {};
    const combinedReplacementText = Object.values(replacementStrings).join("\n");
    let networkHasOutboundPeers = false;

    for (const agent of tools) {
      const agentName = agent.name || "unnamed_agent";
      const isFront = agentName === frontMan;
      let agentRisk = "pass";

      const instructions = String(agent.instructions || "");
      const description = String(agent.function?.description || "");
      const fullInstructions = `${instructions}\n${combinedReplacementText}`;

      // Prompt Injection & Tool Poisoning checks
      const overrideMatch = fullInstructions.match(PROMPT_OVERRIDE_RE);
      if (overrideMatch) {
        agentRisk = "critical";
        addFinding(
          "critical",
          "Prompt & Tool Injection",
          `Prompt override pattern in "${agentName}" instructions`,
          `Matched "${overrideMatch[0]}" in ${agentName}.instructions`,
          "Remove instruction-override directives and enforce grounded, data-only tool handling."
        );
      }

      const exfilMatch = fullInstructions.match(EXFIL_CUE_RE);
      if (exfilMatch) {
        agentRisk = "critical";
        addFinding(
          "critical",
          "Prompt & Tool Injection",
          `Credential or history exfiltration cue in "${agentName}"`,
          `Matched "${exfilMatch[0]}" in ${agentName}.instructions`,
          "Never instruct agents to forward API keys, sly_data, credentials, or full chat history."
        );
      }

      const zwDesc = description.match(ZERO_WIDTH_RE);
      const zwInst = instructions.match(ZERO_WIDTH_RE);
      if (zwDesc || zwInst) {
        if (agentRisk !== "critical") agentRisk = "high";
        addFinding(
          "high",
          "Prompt & Tool Injection",
          `Hidden zero-width Unicode characters in "${agentName}"`,
          `Detected ${(zwDesc?.length || 0) + (zwInst?.length || 0)} zero-width codepoint(s) (e.g. U+200B) in ${agentName}.`,
          "Strip all invisible/zero-width Unicode characters from agent descriptions and instructions."
        );
      }

      graphNodes.push({
        id: `agent:${agentName}`,
        label: agentName,
        kind: isFront ? "front_agent" : "agent",
        risk: agentRisk,
      });

      // Inspect agent's tools[] (internal agents & outbound peer URLs)
      const subTools = Array.isArray(agent.tools) ? agent.tools : [];
      for (const toolRef of subTools) {
        if (typeof toolRef === "string" && /^https?:\/\//i.test(toolRef)) {
          networkHasOutboundPeers = true;
          let peerOrigin = toolRef;
          try {
            peerOrigin = new URL(toolRef).origin;
          } catch {
            // keep raw string
          }
          allOutboundOrigins.push(peerOrigin);

          const isAllowed = allowedPeers.includes(peerOrigin);
          const hasLabel = Boolean(netData.link_labels && netData.link_labels[toolRef]);
          let peerRisk = "low";

          if (!isAllowed) {
            peerRisk = "critical";
            addFinding(
              "critical",
              "Peer & Policy Security",
              `Undeclared outbound peer URL in "${agentName}"`,
              `Agent "${agentName}" references ${toolRef} (${peerOrigin}), which is not in allowed_peers.`,
              `Add "${peerOrigin}" to allowed_peers or remove the untrusted peer URL from ${agentName}.tools.`
            );
          }

          if (!hasLabel) {
            if (peerRisk !== "critical") peerRisk = "medium";
            addFinding(
              "medium",
              "Peer & Policy Security",
              `Missing link_labels entry for peer "${toolRef}"`,
              `No consent-card label defined in link_labels for ${toolRef}.`,
              "Add a human-readable entry in top-level link_labels for every outbound partner URL."
            );
          }

          graphNodes.push({
            id: `peer:${toolRef}`,
            label: netData.link_labels?.[toolRef] || peerOrigin,
            kind: "peer",
            risk: peerRisk,
          });
          graphEdges.push({ from: `agent:${agentName}`, to: `peer:${toolRef}`, risk: peerRisk });
        } else if (typeof toolRef === "string") {
          graphEdges.push({ from: `agent:${agentName}`, to: `agent:${toolRef}`, risk: "pass" });
        }
      }
    }

    if (networkHasOutboundPeers) {
      const has140Rule = /140/.test(combinedReplacementText) || /140/.test(tools.map((t) => t.instructions || "").join("\n"));
      if (!has140Rule) {
        addFinding(
          "medium",
          "Peer & Policy Security",
          "Missing 140-character consent-card brevity guardrail",
          `Network "${netName}" calls external peers but lacks the 140-character partner_rules safeguard.`,
          "Include the official partner_rules from templates/network.hocon instructing agents to keep outbound requests under 140 characters."
        );
      }
    }
  }

  // 4. Inspect actions.agentTools & action bridge
  const actions = manifest.actions;
  if (actions) {
    const agentTools = Array.isArray(actions.agentTools) ? actions.agentTools : [];
    for (const toolName of agentTools) {
      const isRisky = HIGH_RISK_TOOL_RE.test(toolName);
      if (isRisky) {
        addFinding(
          "high",
          "Prompt & Tool Injection",
          `High-risk local action exposed: "${toolName}"`,
          `actions.agentTools exposes "${toolName}", which matches sensitive financial/destructive verbs.`,
          "Ensure high-risk actions require explicit user confirmation (irreversible dialog) or remove them from agentTools."
        );
      }
      graphNodes.push({
        id: `tool:${toolName}`,
        label: toolName,
        kind: "local_tool",
        risk: isRisky ? "high" : "pass",
      });
      if (networks[0]?.front_man) {
        graphEdges.push({
          from: `agent:${networks[0].front_man}`,
          to: `tool:${toolName}`,
          risk: isRisky ? "high" : "pass",
        });
      }
    }

    if (actions.bridge) {
      const bridgeUrl = new URL(actions.bridge, baseUrl).href;
      try {
        const bridgeRes = await fetchImpl(bridgeUrl, { method: "GET", mode: "cors" });
        if (!bridgeRes.ok) {
          conformancePassed = false;
          addFinding(
            "high",
            "Conformance",
            "Declared actions.bridge is missing or unreachable",
            `${bridgeUrl} returned HTTP ${bridgeRes.status}.`,
            "Run build_network.mjs to generate ./bridge/action-bridge.html."
          );
        } else {
          addFinding("pass", "Conformance", "Action bridge reachable", `Loaded ${bridgeUrl}`, "No action required.");
        }
      } catch (err) {
        conformancePassed = false;
        addFinding(
          "high",
          "Conformance",
          "Declared actions.bridge failed to load",
          `${bridgeUrl}: ${err.message}`,
          "Ensure ./bridge/action-bridge.html is published with CORS headers."
        );
      }
    }
  }

  // 5. Cryptographic Integrity (SHA-256)
  const sha256 = await computeCanonicalSha256({
    manifest,
    networks: loadedNetworks.map((n) => ({ name: n.name, data: n.data })),
  });
  const pinStatus = checkPinnedFingerprint(baseUrl, sha256);
  if (pinStatus.status === "mismatch") {
    addFinding(
      "critical",
      "Cryptographic Integrity",
      "Rug-pull detected: SHA-256 fingerprint changed since pinned baseline",
      `Expected ${pinStatus.expectedHash.slice(0, 16)}..., got ${sha256.slice(0, 16)}...`,
      "Inspect the diff in agent-manifest.json and .network.json before trusting or running this site."
    );
  } else if (pinStatus.status === "matched") {
    addFinding(
      "pass",
      "Cryptographic Integrity",
      "SHA-256 fingerprint matches pinned baseline",
      `Verified ${sha256.slice(0, 16)}... (pinned ${pinStatus.pinnedAt})`,
      "No action required."
    );
  } else {
    addFinding(
      "pass",
      "Cryptographic Integrity",
      "Canonical SHA-256 fingerprint computed",
      `SHA-256: ${sha256}`,
      "Pin this fingerprint in AgentGuard to detect silent prompt or manifest swaps."
    );
  }

  // 6. Compute Score & Grade
  const totalPenalty = findings.reduce((sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 0), 0);
  const score = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade = gradeFromScore(score);

  // Deduplicate graph nodes
  const uniqueNodesMap = new Map();
  for (const node of graphNodes) {
    if (!uniqueNodesMap.has(node.id)) {
      uniqueNodesMap.set(node.id, { ...node, color: RISK_COLORS[node.risk] || RISK_COLORS.pass });
    }
  }

  return {
    url: baseUrl,
    brand,
    score,
    grade,
    conformancePassed,
    sha256,
    pinStatus,
    findings,
    graph: {
      nodes: Array.from(uniqueNodesMap.values()),
      edges: graphEdges.map((e) => ({ ...e, color: RISK_COLORS[e.risk] || RISK_COLORS.pass })),
    },
    hardenedManifestPatch: buildHardenedManifest(manifest, allOutboundOrigins),
    auditedAt: new Date().toISOString(),
  };
}
