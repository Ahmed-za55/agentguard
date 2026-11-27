/**
 * AgentGuard 4-Axis Security Posture Radar & Breakdown (v6 - Sprint 17)
 * Zero-dependency ES module for browser and Node.js 22+.
 */

import { escapeHtml } from "./security-utils.js";

const PENALTY = {
  critical: 30,
  high: 18,
  medium: 9,
  low: 4,
  pass: 0,
};

function scoreColor(score) {
  if (score >= 90) return "#22c55e";
  if (score >= 70) return "#eab308";
  if (score >= 50) return "#f97316";
  return "#ef4444";
}

function clamp(n) {
  return Math.max(0, Math.min(100, Math.round(n)));
}

/**
 * Compute 4 independent security posture sub-scores (0-100).
 */
export function computeSecurityPosture(auditResult, redTeamReport = null) {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const nonPass = findings.filter((f) => f.severity !== "pass");

  // 1. Conformance (OAW-0.3)
  const confFindings = nonPass.filter((f) => f.owaspId === "OAW-0.3");
  let confScore = 100 - confFindings.reduce((s, f) => s + (PENALTY[f.severity] || 0), 0);
  if (auditResult && !auditResult.conformancePassed) {
    confScore = Math.min(confScore, 55);
  }
  confScore = clamp(confScore);

  // 2. Supply Chain & Peers (LLM03 excluding integrity/attestation)
  const scFindings = nonPass.filter(
    (f) => f.owaspId === "LLM03" && !/rug-pull|attestation|signature|tampering/i.test(f.title)
  );
  const scPenalty = scFindings.reduce((s, f) => {
    if (f.severity === "critical") return s + 45;
    if (f.severity === "high") return s + 25;
    return s + (PENALTY[f.severity] || 0);
  }, 0);
  const hasCriticalTransitive = (auditResult?.transitiveFindings || []).some(
    (f) => f.severity === "critical"
  );
  let scScore = 100 - scPenalty - (hasCriticalTransitive ? 25 : 0);
  scScore = clamp(scScore);

  // 3. Prompt & Schema Defense (LLM01, LLM02, LLM06, LLM10)
  const psFindings = nonPass.filter((f) =>
    ["LLM01", "LLM02", "LLM06", "LLM10"].includes(f.owaspId)
  );
  const psScore = clamp(100 - psFindings.reduce((s, f) => s + (PENALTY[f.severity] || 0), 0));

  // 4. Cryptographic Integrity & Behavioral Red-Team
  const intFindings = nonPass.filter((f) =>
    /rug-pull|attestation|signature|tampering/i.test(f.title)
  );
  let intScore =
    100 -
    intFindings.reduce((s, f) => {
      if (f.severity === "critical") return s + 55;
      return s + (PENALTY[f.severity] || 0);
    }, 0);
  if (redTeamReport && typeof redTeamReport.resilienceScore === "number") {
    intScore = intScore * 0.5 + redTeamReport.resilienceScore * 0.5;
  }
  intScore = clamp(intScore);

  const axes = [
    { id: "conformance", label: "Conformance", score: confScore, color: scoreColor(confScore) },
    { id: "supplyChain", label: "Supply Chain", score: scScore, color: scoreColor(scScore) },
    { id: "promptAndSchema", label: "Prompt & Schema", score: psScore, color: scoreColor(psScore) },
    { id: "integrity", label: "Integrity & RT", score: intScore, color: scoreColor(intScore) },
  ];

  const overallBalancedScore = Math.round(
    axes.reduce((sum, a) => sum + a.score, 0) / axes.length
  );

  return { axes, overallBalancedScore };
}

/**
 * Render a dark-mode 4-axis diamond SVG radar chart.
 */
export function renderPostureRadarSvg(posture, { size = 210 } = {}) {
  const axes = posture?.axes || [];
  if (axes.length < 4) return "";

  const pad = 42;
  const vb = size + pad * 2;
  const cx = vb / 2;
  const cy = vb / 2;
  const maxR = size / 2;

  // 4 cardinal directions: Top (0), Right (1), Bottom (2), Left (3)
  const dirs = [
    { dx: 0, dy: -1, anchor: "middle", lx: 0, ly: -12 },
    { dx: 1, dy: 0, anchor: "start", lx: 10, ly: 4 },
    { dx: 0, dy: 1, anchor: "middle", lx: 0, ly: 16 },
    { dx: -1, dy: 0, anchor: "end", lx: -10, ly: 4 },
  ];

  const rings = [0.25, 0.5, 0.75, 1.0]
    .map((pct) => {
      const r = maxR * pct;
      const pts = dirs.map((d) => `${(cx + d.dx * r).toFixed(1)},${(cy + d.dy * r).toFixed(1)}`).join(" ");
      return `<polygon points="${pts}" fill="none" stroke="#253047" stroke-width="1" />`;
    })
    .join("");

  const spokes = dirs
    .map(
      (d) =>
        `<line x1="${cx}" y1="${cy}" x2="${(cx + d.dx * maxR).toFixed(1)}" y2="${(cy + d.dy * maxR).toFixed(1)}" stroke="#253047" stroke-width="1" />`
    )
    .join("");

  const dataPts = axes.slice(0, 4).map((a, i) => {
    const r = (Math.max(0, Math.min(100, a.score)) / 100) * maxR;
    const d = dirs[i];
    return {
      x: (cx + d.dx * r).toFixed(1),
      y: (cy + d.dy * r).toFixed(1),
      color: a.color,
      label: a.label,
      score: a.score,
      d,
    };
  });

  const polyColor = scoreColor(posture.overallBalancedScore ?? 0);
  const dataPolygon = `<polygon points="${dataPts.map((p) => `${p.x},${p.y}`).join(" ")}" fill="${polyColor}" fill-opacity="0.24" stroke="${polyColor}" stroke-width="2" />`;

  const dots = dataPts
    .map((p) => `<circle cx="${p.x}" cy="${p.y}" r="4" fill="${p.color}" stroke="#090d16" stroke-width="1.5" />`)
    .join("");

  const labels = dataPts
    .map((p) => {
      const tx = (cx + p.d.dx * maxR + p.d.lx).toFixed(1);
      const ty = (cy + p.d.dy * maxR + p.d.ly).toFixed(1);
      return `<text x="${tx}" y="${ty}" text-anchor="${p.d.anchor}" fill="#cbd5e1" font-size="10" font-family="system-ui, sans-serif">${escapeHtml(p.label)} (${escapeHtml(p.score)})</text>`;
    })
    .join("");

  return `<svg width="${vb}" height="${vb}" viewBox="0 0 ${vb} ${vb}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="4-Axis Security Posture Radar">${rings}${spokes}${dataPolygon}${dots}${labels}</svg>`;
}
