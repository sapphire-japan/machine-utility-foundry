// Reads the trace of one round of the natural repro (trace-preload.mjs, both processes) and states, from that
// evidence only, what each process saw and did. Used only when the repro runs with P02_TRACE=1 (05v).
import { existsSync, readFileSync } from "node:fs";

const SETTLED = new Set(["SETTLED_CONFIRMED", "RECONCILED_SETTLED"]);
const UNRESOLVED = new Set(["SIGNED_IN_FLIGHT", "OUTCOME_UNKNOWN"]);
const fmt = (t, t0) => (t === undefined || t === null ? "-" : `+${(t - t0).toFixed(1)}ms`);

/** What one process did in the round (its events since the last dump). */
export function processView(label, events, self = null) {
  const by = (k) => events.filter((e) => e.k === k);
  const unpaid = by("http").find((e) => e.what === "unpaid-answer" && e.tool === "same_tool");
  const arrival = by("list").find((e) => e.inLock === false);
  const lists = by("list");
  const paidSend = by("http").find((e) => e.what === "paid-send");
  const wal = by("wal");
  const insert = wal.find((w) => w.op === "insert");
  // Lock: requests, holds, and how each wait for another holder was decided.
  const holds = [];
  const placed = [];
  for (const e of events) {
    if (e.k === "place" && e.ok) placed.push({ name: e.name, t: e.t, released: null, takenBack: null });
    if (e.k === "rel") for (const p of placed) if (e.name.startsWith(`${p.name}.`)) p.released = e.t;
    if (e.k === "unlink") for (const p of placed) if (e.name === p.name && p.released === null) p.takenBack = e.t;
  }
  // A ticket counts as held only if this process entered the lock (lockIn) or wrote the WAL while it stood: the
  // SDK can place a ticket and give it up with a marker without ever taking the lock (walLock.ts:797-816).
  const usedIn = (p) => events.some((e) => (e.k === "lockIn" || e.k === "wal") && e.t >= p.t && e.t <= (p.released ?? Infinity));
  for (const p of placed) if (p.takenBack === null && usedIn(p)) holds.push({ label, gen: Number(p.name.slice(2)), from: p.t, to: p.released ?? Infinity });
  // Judgements: each read of another process's ticket, the liveness answers after it, and what came next.
  const judges = [];
  let lastDir = null;
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.k === "dir") lastDir = e;
    if (e.k !== "ticket" || !e.inst || e.inst === self) continue;
    const after = [];
    for (let j = i + 1; j < events.length && after.length < 6; j++) {
      const f = events[j];
      if (f.k === "ticket" || f.k === "dir") break;
      if (f.k === "kill0" || f.k === "exec" || f.k === "place") after.push(f);
    }
    const relSeen = Boolean(lastDir?.names?.some((n) => n.startsWith(`${e.name}.${e.inst}`)));
    const kill = after.find((f) => f.k === "kill0");
    // Only a ps of THAT pid (its own identity read, walLock.ts:349, may run in between).
    const ps = after.find((f) => f.k === "exec" && f.file === "ps" && String(f.args).endsWith(`-p ${e.pid}`));
    const place = after.find((f) => f.k === "place");
    const how = ps ? ` from a fresh ps: "${ps.out}"` : kill ? " from the cached ps reading or /proc" : "";
    let verdict;
    if (relSeen) verdict = "released (its marker was in the folder)";
    else if (kill?.result === "ESRCH") verdict = "dead (kill ESRCH)";
    else if (place?.ok) verdict = `PASSED OVER WITHOUT A MARKER (judged dead${how})`;
    else if (place) verdict = `judged dead WITHOUT A MARKER${how}, lost the race to place the next ticket (${place.code})`;
    else if (kill) verdict = `waited (alive/unknown; ${ps ? `fresh ps "${ps.out}" err=${ps.err}` : "no fresh ps (macOS: the cached reading; Linux /proc and Windows pipe checks are not traced)"})`;
    else verdict = "read only (no liveness check after it)";
    judges.push({ t: e.t, ticket: e.name, inst: e.inst, pid: e.pid, lstart: e.lstart, kill: kill?.result, ps: ps ? { out: ps.out, err: ps.err, ms: ps.ms } : null, verdict });
  }
  const lockDirs = [...new Set(by("place").filter((e) => e.ok && e.dir).map((e) => e.dir))];
  return { label, unpaid, arrival, lists, paidSend, insert, wal, holds, judges, lockDirs, lockEvents: events.filter((e) => /^lock/.test(e.k)), errors: by("lockErr") };
}

/** Two holders at once: a hold of one process that starts inside an unreleased hold of the other. */
export function overlaps(a, b) {
  const out = [];
  for (const x of a.holds) for (const y of b.holds) {
    if (x.from < y.to && y.from < x.to) out.push({ first: x.from <= y.from ? x : y, second: x.from <= y.from ? y : x });
  }
  return out;
}

/** WAL lines of the given attempt ids, as they are in the file now. */
export function walLines(walPath, ids) {
  if (!existsSync(walPath)) return [];
  const out = [];
  for (const line of readFileSync(walPath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    let e;
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    const id = e.attemptId ?? e.record?.attemptId;
    if (!id || !ids.some((p) => id.startsWith(p))) continue;
    out.push(e.op === "insert" ? `insert ${id.slice(0, 8)} ${e.record.state} created=${e.record.createdAtUtc} digest=${String(e.record.requestDigest).slice(0, 12)}` : `patch ${id.slice(0, 8)} ${JSON.stringify(e.patch)}`);
  }
  return out;
}

/**
 * Classifies a round. `first` is the process whose payment was sent first; `other` is the other one. The
 * question the evidence answers: when the other process ARRIVED (its copy outside the lock), what did the WAL
 * say about the first payment?
 */
export function classify(first, other) {
  const id = first.insert?.id;
  const settledAt = first.wal.find((w) => w.id === id && SETTLED.has(w.state))?.t;
  const seen = other.arrival?.records?.find((r) => r.id === id);
  let arrival;
  if (!other.arrival) arrival = "no arrival copy (it did not reach the paid step)";
  else if (!id) arrival = "the first payment has no insert in the trace";
  else if (seen && SETTLED.has(seen.state)) arrival = "after the first was settled in the WAL";
  else if (seen && UNRESOLVED.has(seen.state)) arrival = "while the first was in flight in the WAL";
  else if (seen) arrival = `with the first in state ${seen.state}`;
  else if (first.insert && other.arrival.t < first.insert.t) arrival = "before the first was written to the WAL";
  else arrival = "the first was not in its copy though written before (read before the write was visible?)";
  return { arrival, settledAt, seen: seen?.state ?? null };
}

/** The summary lines printed for a round (each starts with P02EVIDENCE). */
export function evidenceLines(round, t0, views, signatures, walPath) {
  const L = [];
  const p = (s) => L.push(`P02EVIDENCE r${round} ${s}`);
  signatures.forEach((s, k) => {
    const by = views.find((v) => v.paidSend?.nonce && s.nonce?.toLowerCase().startsWith(v.paidSend.nonce.toLowerCase()));
    p(`signature #${k + 1} by ${by?.label ?? "?"} nonce=${String(s.nonce).slice(0, 12)} payee got it ${fmt(s.atPerf, t0)}`);
  });
  for (const v of views) {
    p(`${v.label}: 402 ${fmt(v.unpaid?.t, t0)} | arrival copy ${fmt(v.arrival?.t0, t0)}..${fmt(v.arrival?.t, t0)} saw ${JSON.stringify(v.arrival?.records ?? null)}`);
    p(`${v.label}: lock ${v.lockEvents.map((e) => `${e.k}${fmt(e.t, t0)}`).join(" ")} | holds ${v.holds.map((h) => `g-${h.gen}[${fmt(h.from, t0)}..${fmt(h.to === Infinity ? undefined : h.to, t0)}]`).join(" ")}`);
    for (const j of v.judges) p(`${v.label}: judged ${j.ticket} of ${j.inst} pid=${j.pid} lstart="${j.lstart ?? ""}" ${fmt(j.t, t0)}: kill0=${j.kill ?? "-"} ps=${j.ps ? JSON.stringify(j.ps) : "none"} -> ${j.verdict}`);
    p(`${v.label}: lists ${v.lists.map((l) => `${l.inLock ? "in" : "out"}${fmt(l.t, t0)}:${l.records.map((r) => `${r.id}/${r.state}`).join(",") || "[]"}`).join(" ")}`);
    p(`${v.label}: wal ${v.wal.map((w) => `${w.op}:${w.id}:${w.state ?? ""}${fmt(w.t, t0)}`).join(" ")} | paid-send ${fmt(v.paidSend?.t, t0)} nonce=${v.paidSend?.nonce ?? "-"}`);
    for (const e of v.errors) p(`${v.label}: lock error ${e.code} ${e.msg}`);
  }
  const dirs = views.map((v) => `${v.label}=${JSON.stringify(v.lockDirs)}`).join(" ");
  const same = JSON.stringify(views[0].lockDirs) === JSON.stringify(views[1].lockDirs);
  p(`lock folders: ${same ? "same" : "DIFFERENT"} ${dirs}`);
  const nonces = signatures.map((s) => String(s.nonce).toLowerCase());
  p(`signatures: ${new Set(nonces).size} distinct nonce(s) of ${nonces.length} paid requests`);
  const ov = overlaps(views[0], views[1]);
  p(`two holders at once: ${ov.length === 0 ? "none" : ov.map((o) => `${o.first.label} g-${o.first.gen} and ${o.second.label} g-${o.second.gen} from ${fmt(o.second.from, t0)}`).join("; ")}`);
  const ids = views.map((v) => v.insert?.id).filter(Boolean);
  for (const l of walLines(walPath, ids)) p(`WAL ${l}`);
  return L;
}
