import path from "node:path";
import { pathToFileURL } from "node:url";
import { redactSecretLikeValues } from "../site/js/report-export.js";

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function artifactUri(targetLabel) {
  const target = redactSecretLikeValues(String(targetLabel));
  if (/^https?:\/\//i.test(target)) return new URL(target).href;
  return pathToFileURL(path.resolve(target)).href;
}

function sanitizeUnreadImports(list) {
  if (!Array.isArray(list)) return [];
  return list.map((u) => ({
    url: redactSecretLikeValues(String(u?.url || "")),
    reason: String(u?.reason || "unknown"),
    fromUrl: redactSecretLikeValues(String(u?.fromUrl || "")),
    depth: typeof u?.depth === "number" ? u.depth : null,
  }));
}

export function buildSarifReport(result, targetLabel) {
  const nonPass = result.findings.filter((finding) => finding.severity !== "pass");
  const rulesMap = new Map();
  for (const finding of nonPass) {
    if (!rulesMap.has(finding.owaspId)) {
      rulesMap.set(finding.owaspId, {
        id: finding.owaspId,
        name: redactSecretLikeValues(finding.owaspLabel || finding.owaspId),
        shortDescription: {
          text: redactSecretLikeValues(finding.owaspLabel || finding.owaspId),
        },
      });
    }
  }

  const rulesList = Array.from(rulesMap.values());
  const ruleIndexMap = new Map(rulesList.map((r, idx) => [r.id, idx]));
  const unreadImports = sanitizeUnreadImports(result.bridgeAudit?.unreadImports);
  const analysisIncomplete = Boolean(
    result.bridgeAudit?.analysisIncomplete ||
    result.bridgeAudit?.status === "incomplete" ||
    result.bridgeAudit?.status === "not_readable"
  );

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentGuard",
            version: "2.0.0",
            informationUri: "https://github.com/cognizant-ai-labs/agentic-web",
            rules: rulesList,
          },
        },
        properties: {
          bridgeStatus: result.bridgeAudit?.status ?? "unknown",
          analysisIncomplete,
          unreadImportsCount: unreadImports.length,
          unreadImports,
        },
        results: nonPass.map((finding) => {
          const props = {};
          if (finding.ruleId) props.canonicalRuleId = String(finding.ruleId);
          if (finding.exposureScope) props.exposureScope = String(finding.exposureScope);
          if (finding.confidence) props.confidence = String(finding.confidence);
          if (Array.isArray(finding.unreadImports) && finding.unreadImports.length) {
            props.unreadImports = sanitizeUnreadImports(finding.unreadImports);
          }
          if (Array.isArray(finding.originModules) && finding.originModules.length) {
            props.originModules = finding.originModules.map((m) => redactSecretLikeValues(String(m)));
          }
          if (finding.exposureScope === "reachability_uncertainty") {
            props.analysisIncomplete = true;
          }
          return {
            ruleId: finding.owaspId,
            ruleIndex: ruleIndexMap.get(finding.owaspId),
            level: sarifLevel(finding.severity),
            message: {
              text: redactSecretLikeValues(
                `[${String(finding.severity).toUpperCase()}] ${finding.title} ? ${finding.evidence} | Remediation: ${finding.remediation}`
              ),
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: artifactUri(targetLabel),
                  },
                },
              },
            ],
            ...(Object.keys(props).length ? { properties: props } : {}),
          };
        }),
      },
    ],
  };
}
