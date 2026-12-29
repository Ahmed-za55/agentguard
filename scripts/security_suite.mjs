import { spawnSync } from "node:child_process";

const suites = [
  { name: "3-Lock Runtime Benchmark", file: "scripts/runtime_benchmark.mjs" },
  { name: "Security Mutation Tester", file: "scripts/mutation_test.mjs" },
  { name: "Adaptive Red-Team (60 variants)", file: "scripts/adaptive_redteam.mjs" },
  { name: "Benign FP Stress Eval (30 cases)", file: "scripts/fp_stress_eval.mjs" },
];

console.log("AgentGuard Continuous Security Suite");
console.log("Suite                              Result  Time (ms)  Summary");
console.log("---------------------------------  ------  ---------  -------");

let failed = 0;
for (const s of suites) {
  const start = performance.now();
  const proc = spawnSync(process.execPath, [s.file], { encoding: "utf8" });
  const ms = (performance.now() - start).toFixed(1);
  const lines = (proc.stdout || "").trim().split(/\r?\n/).filter(Boolean);
  const summary = lines.find((l) => /MUTATION SCORE|ADAPTIVE RED-TEAM|FP STRESS EVAL|exact|PASS|Total/i.test(l)) || lines[0] || "";
  const ok = proc.status === 0;
  if (!ok) failed += 1;
  console.log(`${s.name.padEnd(33)}  ${(ok ? "PASS" : "FAIL").padEnd(6)}  ${ms.padStart(9)}  ${summary.slice(0, 80)}`);
  if (!ok && proc.stderr) {
    console.error(proc.stderr.trim());
  }
}

console.log("\nFrozen historical baselines (intentionally unmodified): docs/HOLDOUT_EVAL_REPORT.md, docs/V151_UNSEEN_HOLDOUT.md");
if (failed > 0) {
  process.exit(1);
}
