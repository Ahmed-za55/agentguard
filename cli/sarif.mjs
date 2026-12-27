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
            rules: Array.from(rulesMap.values()),
          },
        },
        results: nonPass.map((finding) => ({
          ruleId: finding.owaspId,
          level: sarifLevel(finding.severity),
          message: {
            text: redactSecretLikeValues(
              `[${String(finding.severity).toUpperCase()}] ${finding.title} — ${finding.evidence} | Remediation: ${finding.remediation}`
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
        })),
      },
    ],
  };
}
