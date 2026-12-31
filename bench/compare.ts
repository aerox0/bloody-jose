import { existsSync } from "node:fs";
import { resolve } from "node:path";

interface BenchRow {
  engine: string;
  name: string;
  iters: number;
  total_ns: number;
  p50_ns: number;
  p99_ns: number;
}

const repoRoot = resolve(import.meta.dir, "..");
const jsRunner = resolve(import.meta.dir, "js_runner.mjs");
const awslcBin = resolve(repoRoot, ".blood/bloody_jose_bench_awslc");
const hasAwslc = existsSync(awslcBin);

const targets: { label: string; cmd: string[] }[] = [
  { label: "bloody-jose (Pure)", cmd: [resolve(repoRoot, ".blood/bloody_jose_bench")] },
  ...(hasAwslc ? [{ label: "bloody-jose (AWS-LC)", cmd: [awslcBin] }] : []),
  { label: "jose@6.3.1 (Bun)", cmd: ["bun", jsRunner, "jose@6.3.1 (Bun)"] },
  { label: "jose@6.3.1 (Node)", cmd: ["node", jsRunner, "jose@6.3.1 (Node)"] },
];

const rowsByName = new Map<string, Map<string, BenchRow>>();
const order: string[] = [];

for (const target of targets) {
  process.stderr.write(`Running ${target.label}...\n`);
  const proc = Bun.spawnSync(target.cmd, {
    cwd: repoRoot,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (proc.exitCode !== 0) {
    const stderr = Buffer.from(proc.stderr).toString("utf8");
    throw new Error(`${target.label} failed (exit ${proc.exitCode}):\n${stderr}`);
  }
  const stdout = Buffer.from(proc.stdout).toString("utf8").trim();
  for (const line of stdout.split("\n")) {
    if (!line.trim()) continue;
    const row = JSON.parse(line) as BenchRow;
    if (!rowsByName.has(row.name)) {
      rowsByName.set(row.name, new Map());
      order.push(row.name);
    }
    rowsByName.get(row.name)!.set(target.label, row);
  }
}

function opsPerSec(row: BenchRow): number {
  return (row.iters * 1e9) / row.total_ns;
}

function fmtOps(ops: number): string {
  if (ops >= 1000) {
    return `${Math.round(ops).toLocaleString("en-US")} ops/s`;
  }
  return `${ops.toFixed(1)} ops/s`;
}

function fmtUs(ns: number): string {
  const us = ns / 1000;
  if (us >= 1000) {
    return `${(us / 1000).toFixed(2)} ms`;
  }
  if (us >= 100) {
    return `${Math.round(us)} us`;
  }
  return `${us.toFixed(1)} us`;
}

function fmtCell(row: BenchRow | undefined): string {
  if (!row) return "—";
  return `${fmtOps(opsPerSec(row))} (${fmtUs(row.p50_ns)} / ${fmtUs(row.p99_ns)})`;
}

function fmtRatio(num: BenchRow | undefined, den: BenchRow | undefined): string {
  if (!num || !den) return "—";
  const r = opsPerSec(num) / opsPerSec(den);
  return r >= 10 ? `**${r.toFixed(1)}x**` : `**${r.toFixed(2)}x**`;
}

if (hasAwslc) {
  console.log(
    "| Workload | bloody-jose (Pure) | bloody-jose (AWS-LC) | jose@6.3.1 (Bun) | jose@6.3.1 (Node) | AWS-LC vs Bun | AWS-LC vs Node |",
  );
  console.log("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const name of order) {
    const m = rowsByName.get(name)!;
    const pure = m.get("bloody-jose (Pure)");
    const awslc = m.get("bloody-jose (AWS-LC)");
    const bun = m.get("jose@6.3.1 (Bun)");
    const node = m.get("jose@6.3.1 (Node)");
    console.log(
      `| \`${name}\` | ${fmtCell(pure)} | ${fmtCell(awslc)} | ${fmtCell(bun)} | ${fmtCell(node)} | ${fmtRatio(awslc, bun)} | ${fmtRatio(awslc, node)} |`,
    );
  }
} else {
  console.log(
    "| Workload | bloody-jose (Pure) | jose@6.3.1 (Bun) | jose@6.3.1 (Node) | Pure vs Bun | Pure vs Node |",
  );
  console.log("| --- | ---: | ---: | ---: | ---: | ---: |");
  for (const name of order) {
    const m = rowsByName.get(name)!;
    const pure = m.get("bloody-jose (Pure)");
    const bun = m.get("jose@6.3.1 (Bun)");
    const node = m.get("jose@6.3.1 (Node)");
    console.log(
      `| \`${name}\` | ${fmtCell(pure)} | ${fmtCell(bun)} | ${fmtCell(node)} | ${fmtRatio(pure, bun)} | ${fmtRatio(pure, node)} |`,
    );
  }
}
console.log("\n*Cell format: `ops/sec (p50 / p99 latency)`. All runs use fixed `iss`/`aud`/`sub`/`iat`/`exp` claims, pre-generated keys, warmup iterations, and at least 500 ms measured steady-state per workload.*");
