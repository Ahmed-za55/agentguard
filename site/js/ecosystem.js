/**
 * AgentGuard Live Open Agentic Web Ecosystem Directory & Batch Health Scanner (v5 - Sprint 15)
 * Zero-dependency ES module for browser and Node.js 22+.
 */

import { validateTargetUrl } from "./security-utils.js";
import { auditSupplyChain } from "./auditor.js";

export const ECOSYSTEM_DIRECTORY = [
  {
    id: "worldwide-agentic-web",
    name: "The Open Agentic Web Challenge",
    url: "https://worldwideagenticweb.org/",
    category: "Official Hub",
    description: "Official Cognizant Open Agentic Web Challenge portal and reference directory.",
  },
  {
    id: "agentguard",
    name: "AgentGuard",
    url: "https://ahmed-za55.github.io/agentguard/",
    category: "Security & Trust",
    description: "Browser-native security auditor, multi-hop crawler, ECDSA attestations, and active red-team firewall.",
  },
  {
    id: "runglab",
    name: "RungLab Trust Peer",
    url: "https://agentic.runglab.dev/",
    category: "Security & MCP",
    description: "Audits MCP configs, tools/list schemas, and Open Agentic Web MVP 0.3 manifests.",
  },
  {
    id: "factgate",
    name: "FactGate",
    url: "https://factgate.vercel.app/",
    category: "Trust & Payment",
    description: "Trust and payment verification gate for Open Agentic Websites.",
  },
  {
    id: "rayo",
    name: "Rayo",
    url: "https://akshit9162.github.io/rayo/",
    category: "Agentic Search",
    description: "Agentic web search and discovery assistant.",
  },
  {
    id: "bounty-desk",
    name: "Bounty Desk",
    url: "https://jdz-green.github.io/bounty-desk/",
    category: "Agent Bounties",
    description: "Live job board for agents with machine-payable settlement.",
  },
  {
    id: "openrfq",
    name: "OpenRFQ Procurement Desk",
    url: "https://lab-buyer.komalvardhan.com/",
    category: "Commerce",
    description: "Multi-supplier sealed-quote procurement desk with OpenRFQ SDK.",
  },
  {
    id: "trip-relay",
    name: "Trip Relay",
    url: "https://pham-canh.github.io/trip-relay/",
    category: "Travel Interop",
    description: "Cross-origin travel planning and relay agent network.",
  },
  {
    id: "recalled",
    name: "Recalled?",
    url: "https://chen931222.github.io/recalled/",
    category: "Product Safety",
    description: "Product safety and recall verification assistant.",
  },
];

/**
 * Batch-audit a list of Open Agentic Websites with bounded concurrency.
 */
export async function batchAuditEcosystem(
  sites = ECOSYSTEM_DIRECTORY,
  { concurrency = 3, maxDepth = 0, onProgress = null, fetch = globalThis.fetch } = {}
) {
  const totalCount = sites.length;
  const results = new Array(totalCount);
  let nextIndex = 0;
  let completedCount = 0;

  async function worker() {
    while (true) {
      const idx = nextIndex++;
      if (idx >= totalCount) break;
      const site = sites[idx];
      let entryResult;

      try {
        const safeUrl = validateTargetUrl(site.url);
        const audit = await auditSupplyChain(safeUrl, { maxDepth, fetch });
        const criticalCount = (audit.findings || []).filter((f) => f.severity === "critical").length;
        entryResult = {
          id: site.id,
          name: site.name,
          url: safeUrl,
          category: site.category,
          description: site.description || "",
          reachable: Boolean(audit.reachable),
          conformancePassed: Boolean(audit.conformancePassed),
          score: audit.effectiveScore ?? audit.score ?? 0,
          grade: audit.effectiveGrade ?? audit.grade ?? "F",
          tokens: audit.mcpSchemaAnalysis?.totalEstimatedTokens ?? null,
          sha256Prefix: audit.sha256 ? audit.sha256.slice(0, 10) : null,
          criticalCount,
          error: audit.reachable ? null : "Unreachable or CORS blocked",
          fullResult: audit,
        };
      } catch (err) {
        entryResult = {
          id: site.id,
          name: site.name,
          url: site.url,
          category: site.category,
          description: site.description || "",
          reachable: false,
          conformancePassed: false,
          score: 0,
          grade: "F",
          tokens: null,
          sha256Prefix: null,
          criticalCount: 1,
          error: err?.message || "Audit failed",
          fullResult: null,
        };
      }

      results[idx] = entryResult;
      completedCount += 1;
      if (typeof onProgress === "function") {
        onProgress(entryResult, completedCount, totalCount);
      }
    }
  }

  const workerCount = Math.max(1, Math.min(concurrency, totalCount));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  return results.sort((a, b) => {
    if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
    return b.score - a.score;
  });
}
