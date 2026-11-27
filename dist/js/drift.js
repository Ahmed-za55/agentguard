/**
 * AgentGuard Historical Audit Timeline & Security Drift Monitor (v4 - Sprint 10)
 * Zero-dependency ES module with pluggable storage adapter (browser localStorage or Node mock).
 */

const MAX_SNAPSHOTS = 20;

function getStorage(storage) {
  if (storage) return storage;
  if (typeof globalThis.localStorage !== "undefined") return globalThis.localStorage;
  return null;
}

function storageKey(url) {
  const normalized = String(url || "").trim().replace(/\/+$/, "") + "/";
  return `agentguard:drift:${normalized}`;
}

export function getAuditHistory(url, storage = null) {
  const store = getStorage(storage);
  if (!store) return [];
  try {
    const raw = store.getItem(storageKey(url));
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function clearAuditHistory(url, storage = null) {
  const store = getStorage(storage);
  if (!store) return false;
  store.removeItem(storageKey(url));
  return true;
}

export function recordAuditSnapshot(auditResult, policyEvaluation = null, storage = null) {
  const store = getStorage(storage);
  if (!store || !auditResult?.url) return null;

  const findings = Array.isArray(auditResult.findings) ? auditResult.findings : [];
  const snapshot = {
    timestamp: auditResult.auditedAt || new Date().toISOString(),
    directScore: auditResult.directScore ?? auditResult.score ?? 0,
    effectiveScore: auditResult.effectiveScore ?? auditResult.score ?? 0,
    grade: auditResult.effectiveGrade ?? auditResult.grade ?? "F",
    sha256: auditResult.sha256 || null,
    criticalCount: findings.filter((f) => f.severity === "critical").length,
    highCount: findings.filter((f) => f.severity === "high").length,
    policyDecision: policyEvaluation?.decision || null,
  };

  const history = getAuditHistory(auditResult.url, store);
  history.push(snapshot);
  const trimmed = history.slice(-MAX_SNAPSHOTS);
  store.setItem(storageKey(auditResult.url), JSON.stringify(trimmed));
  return snapshot;
}

export function computeSecurityDrift(url, currentAuditResult, storage = null) {
  const history = getAuditHistory(url, storage);
  if (history.length === 0) {
    return {
      hasHistory: false,
      historyCount: 0,
      previousSnapshot: null,
      scoreDelta: 0,
      effectiveDelta: 0,
      sha256Changed: false,
      status: "baseline",
      summary: "Initial baseline recorded. Future audits will track score and SHA-256 drift.",
    };
  }

  const prev = history[history.length - 1];
  const curDirect = currentAuditResult?.directScore ?? currentAuditResult?.score ?? 0;
  const curEffective = currentAuditResult?.effectiveScore ?? currentAuditResult?.score ?? 0;
  const scoreDelta = curDirect - (prev.directScore ?? 0);
  const effectiveDelta = curEffective - (prev.effectiveScore ?? 0);
  const sha256Changed = Boolean(
    prev.sha256 && currentAuditResult?.sha256 && prev.sha256 !== currentAuditResult.sha256
  );

  let status = "stable";
  let summary = "No security drift detected since the previous audit.";

  if (sha256Changed && effectiveDelta < 0) {
    status = "tampered_drift";
    summary = `Tampered drift: manifest SHA-256 changed and effective score dropped by ${Math.abs(effectiveDelta)} pts.`;
  } else if (effectiveDelta < 0) {
    status = "regressed";
    summary = `Security regression: effective score dropped by ${Math.abs(effectiveDelta)} pts (${prev.effectiveScore} -> ${curEffective}).`;
  } else if (effectiveDelta > 0) {
    status = "improved";
    summary = `Security improved: effective score increased by +${effectiveDelta} pts (${prev.effectiveScore} -> ${curEffective}).`;
  } else if (sha256Changed) {
    status = "stable";
    summary = "Manifest SHA-256 updated while effective score remained unchanged.";
  }

  return {
    hasHistory: true,
    historyCount: history.length,
    previousSnapshot: prev,
    scoreDelta,
    effectiveDelta,
    sha256Changed,
    status,
    summary,
  };
}

export function renderDriftSparklineSvg(snapshots, { width = 220, height = 44 } = {}) {
  const list = Array.isArray(snapshots) ? snapshots : [];
  if (list.length === 0) {
    return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg"></svg>`;
  }

  const pad = 6;
  const innerW = Math.max(1, width - pad * 2);
  const innerH = Math.max(1, height - pad * 2);

  const pts = list.map((s, idx) => {
    const x = list.length === 1 ? width / 2 : pad + (idx / (list.length - 1)) * innerW;
    const score = Math.max(0, Math.min(100, Number(s.effectiveScore ?? 0)));
    const y = pad + ((100 - score) / 100) * innerH;
    const color = score >= 90 ? "#22c55e" : score >= 70 ? "#eab308" : score >= 50 ? "#f97316" : "#ef4444";
    return { x: Number(x.toFixed(1)), y: Number(y.toFixed(1)), color, score };
  });

  const polylinePts = pts.map((p) => `${p.x},${p.y}`).join(" ");
  const circles = pts
    .map((p) => `<circle cx="${p.x}" cy="${p.y}" r="3.5" fill="${p.color}" />`)
    .join("");

  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Security score drift sparkline"><polyline fill="none" stroke="#3b82f6" stroke-width="2" points="${polylinePts}" />${circles}</svg>`;
}
