// P0-2 05zzx E: the sum of "calls that arrived mid-send" over the natural-timing runs of one workflow.
//
// stress-kill.repro.mjs prints arrivalsMidSend of a natural-timing run (--delays 0, the pair) without judging it,
// and with P02_MIDSEND_OUT=<file> appends one JSON line per run. The workflow uploads those files from every OS job
// and runs this script over all of them: it fails only if, summed over every OS, no call arrived mid-send (the
// measurement would then be blind, not the product wrong). A run with the preload holds (--delays 1) is judged on
// its own in stress-kill and is not counted here.
//
// 06c 4: with --expect-runs <n> it also fails when fewer than n natural-timing runs were recorded (a pair step that
// died before writing, or a job whose step lost P02_MIDSEND_OUT, would otherwise just be missing), and with
// --expect-platforms a,b,c when a platform (process.platform) sent none.
//
// Usage: node test/p02Repro/mid-send-total.mjs <dir with *.jsonl files> [--expect-runs n] [--expect-platforms a,b]
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const argv = process.argv.slice(2);
const dir = argv[0];
if (!dir || dir.startsWith("--")) {
  console.error("usage: node test/p02Repro/mid-send-total.mjs <dir> [--expect-runs n] [--expect-platforms a,b]");
  process.exit(2);
}
const optArg = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i > 0 && argv[i + 1] !== undefined ? argv[i + 1] : undefined;
};
const expectRuns = optArg("expect-runs") === undefined ? undefined : Number(optArg("expect-runs"));
if (expectRuns !== undefined && !(Number.isInteger(expectRuns) && expectRuns > 0)) {
  console.error(`--expect-runs takes a whole number above 0, got "${optArg("expect-runs")}"`);
  process.exit(2);
}
const expectPlatforms = (optArg("expect-platforms") ?? "").split(",").filter(Boolean);

const files = [];
const walk = (d) => {
  for (const name of readdirSync(d)) {
    const p = join(d, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (name.endsWith(".jsonl")) files.push(p);
  }
};
walk(dir);

let total = 0;
let runs = 0;
const byPlatform = {};
const runsByPlatform = {};
for (const f of files.sort()) {
  for (const line of readFileSync(f, "utf8").split("\n")) {
    if (!line.trim()) continue;
    const r = JSON.parse(line);
    if (r.delays) continue; // judged per run in stress-kill
    runs += 1;
    total += Number(r.midSend) || 0;
    const k = `${r.platform} ${r.node}`;
    byPlatform[k] = (byPlatform[k] ?? 0) + (Number(r.midSend) || 0);
    runsByPlatform[r.platform] = (runsByPlatform[r.platform] ?? 0) + 1;
    console.log(`P02MIDSEND ${f}: mode=${r.mode} seed=${r.seed} midSend=${r.midSend} arrivalsReported=${r.arrivalsReported} payments=${r.payments}`);
  }
}
console.log(
  `P02MIDSEND files=${files.length} naturalRuns=${runs}${expectRuns === undefined ? "" : ` (expected ${expectRuns})`} total=${total} byPlatform=${JSON.stringify(byPlatform)} runsByPlatform=${JSON.stringify(runsByPlatform)}`,
);
const failures = [];
if (runs === 0) failures.push("no natural-timing run was recorded: nothing to sum (the pair steps did not run or wrote nothing)");
if (expectRuns !== undefined && runs < expectRuns) failures.push(`only ${runs} of the ${expectRuns} expected natural-timing runs were recorded`);
for (const p of expectPlatforms) if (!runsByPlatform[p]) failures.push(`no natural-timing run was recorded from ${p}`);
if (runs > 0 && total === 0) failures.push("over every OS job of this workflow, no call arrived mid-send: the natural-timing measurement saw nothing");
for (const m of failures) console.error(`P02MIDSEND ${m}`);
if (failures.length) process.exit(1);
