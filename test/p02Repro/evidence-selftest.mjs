// Self-test of the lock-overlap judgement in evidence.mjs (05zj A), on made-up traces of two processes.
// Run: node test/p02Repro/evidence-selftest.mjs
//  - CI 4's shape: the old holder's release-marker write is called before the next ticket is placed, and returns
//    after it. Not two holders (the marker was on disk); the measure up to CI 4 counted it.
//  - Real: the old holder writes the WAL, or is still inside its locked function, after the next ticket is placed.
//    Must be counted, with workAfter.
import assert from "node:assert/strict";
import test from "node:test";
import { overlaps, processView } from "./evidence.mjs";

const dir = "/w/wal.jsonl.lock.d";
const holder = (label, gen, t) => [
  { t: t.place, k: "place", how: "link", name: `g-${gen}`, ok: true, dir },
  { t: t.lockIn, k: "lockIn", id: label },
  ...(t.wal ?? []).map((w) => ({ t: w, k: "wal", op: "patch" })),
  { t: t.lockOut, k: "lockOut", id: label },
  { t: t.relReturned, k: "rel", name: `g-${gen}.${"a".repeat(32)}.rel`, start: t.relStart },
];
const view = (label, events) => processView(label, events.sort((a, b) => a.t - b.t));

test("CI 4 shape: marker write called before the next ticket, returned after it -> not two holders", () => {
  const a = view("A", holder("A", 1633, { place: 0, lockIn: 0.1, wal: [2], lockOut: 3, relStart: 3.2, relReturned: 4.2 }));
  const b = view("B", holder("B", 1634, { place: 3.8, lockIn: 3.9, wal: [5], lockOut: 6, relStart: 6.1, relReturned: 6.5 }));
  assert.equal(overlaps(a, b).length, 0, "counted as two holders though the old holder had started its release");
  const old = overlaps(a, b, "returned");
  assert.equal(old.length, 1, "the measure up to CI 4 should still see the 0.4 ms overlap");
  assert.equal(old[0].overlapMs, 0.4);
  assert.equal(old[0].workAfter, false);
});

test("real: the old holder writes the WAL after the next ticket was placed -> two holders, workAfter", () => {
  const a = view("A", holder("A", 1633, { place: 0, lockIn: 0.1, wal: [2, 4.5], lockOut: 4.6, relStart: 4.7, relReturned: 5 }));
  const b = view("B", holder("B", 1634, { place: 3.8, lockIn: 3.9, wal: [5.5], lockOut: 6, relStart: 6.1, relReturned: 6.5 }));
  const now = overlaps(a, b);
  assert.equal(now.length, 1, "a real overlap was not counted");
  assert.equal(now[0].workAfter, true);
});

test("real: the old holder is still inside its locked function (no write) after the next ticket -> two holders", () => {
  const a = view("A", holder("A", 1633, { place: 0, lockIn: 0.1, wal: [2], lockOut: 4.2, relStart: 4.3, relReturned: 4.6 }));
  const b = view("B", holder("B", 1634, { place: 3.8, lockIn: 3.9, wal: [5.5], lockOut: 6, relStart: 6.1, relReturned: 6.5 }));
  const now = overlaps(a, b);
  assert.equal(now.length, 1);
  assert.equal(now[0].workAfter, true);
});

test("real: the old holder writes its release marker early and goes on writing the WAL -> workAfterRelease, and the overlap is counted", () => {
  const a = view("A", holder("A", 1633, { place: 0, lockIn: 0.1, wal: [5], lockOut: 6, relStart: 1, relReturned: 1.3 }));
  const b = view("B", holder("B", 1634, { place: 2, lockIn: 2.1, wal: [3], lockOut: 3.5, relStart: 3.6, relReturned: 4 }));
  assert.equal(a.holds[0].workAfterRelease, true);
  assert.equal(a.holds[0].to, 6, "the hold must last to the holder's last work");
  assert.equal(b.holds[0].workAfterRelease, false);
  const now = overlaps(a, b);
  assert.equal(now.length, 1);
  assert.equal(now[0].workAfter, true);
});

test("basis: the later holder's judgement of the ticket below (clock-free evidence of the order)", () => {
  const ev = holder("B", 1634, { place: 3.8, lockIn: 3.9, wal: [5], lockOut: 6, relStart: 6.1, relReturned: 6.5 });
  const inst = "c".repeat(32);
  ev.push({ t: 3.5, k: "dir", names: ["g-1633", `g-1633.${inst}.rel`] }, { t: 3.6, k: "ticket", name: "g-1633", inst, pid: 1 });
  const b = view("B", ev);
  assert.match(b.holds[0].basis, /^released/);
});

test("an old trace without the marker write's start still ends the hold where the write returned", () => {
  const ev = holder("A", 7, { place: 0, lockIn: 0.1, wal: [1], lockOut: 2, relStart: undefined, relReturned: 3 });
  const a = view("A", ev);
  assert.equal(a.holds[0].to, 3);
});
