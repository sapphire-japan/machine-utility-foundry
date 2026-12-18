// P0-2 05zzx E: the sum of "calls that arrived mid-send" over the natural-timing runs of one workflow.
//
// stress-kill.repro.mjs prints arrivalsMidSend of a natural-timing run (--delays 0, the pair) without judging it,
// and with P02_MIDSEND_OUT=<file> appends one JSON line per run. The workflow uploads those files from every OS job
// and runs this script over all of them: it fails only if, summed over every OS, no call arrived mid-send (the
// measurement would then be blind, not the product wrong). A run with the preload holds (--delays 1) is judged on
// its own in stress-kill and is not counted here.
//
// Usage: node test/p02Repro/mid-send-total.mjs <dir with *.jsonl files>
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2];
if (!dir) {
  console.error("usage: node test/p02Repro/mid-send-total.mjs <dir>");
  process.exit(2);
}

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
for (const f of files.sort()) {
  for (const line of readFileSync(f, "utf8").split("\n")) {
    if (!line.trim()) continue;
    const r = JSON.parse(line);
    if (r.delays) continue; // judged per run in stress-kill
    runs += 1;
    total += Number(r.midSend) || 0;
    const k = `${r.platform} ${r.node}`;
    byPlatform[k] = (byPlatform[k] ?? 0) + (Number(r.midSend) || 0);
    console.log(`P02MIDSEND ${f}: mode=${r.mode} seed=${r.seed} midSend=${r.midSend} arrivalsReported=${r.arrivalsReported} payments=${r.payments}`);
  }
}
console.log(`P02MIDSEND files=${files.length} naturalRuns=${runs} total=${total} byPlatform=${JSON.stringify(byPlatform)}`);
if (runs === 0) {
  console.error("P02MIDSEND no natural-timing run was recorded: nothing to sum (the pair steps did not run or wrote nothing)");
  process.exit(1);
}
if (total === 0) {
  console.error("P02MIDSEND over every OS job of this workflow, no call arrived mid-send: the natural-timing measurement saw nothing");
  process.exit(1);
}
