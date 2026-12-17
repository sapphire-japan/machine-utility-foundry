// Self-test of the lock-overlap judgement in evidence.mjs (05zj A), on made-up traces of two processes.
// Run: node test/p02Repro/evidence-selftest.mjs
//  - CI 4's shape: the old holder's release-marker write is called before the next ticket is placed, and returns
//    after it. Not two holders (the marker was on disk); the measure up to CI 4 counted it.
//  - Real: the old holder writes the WAL, or is still inside its locked function, after the next ticket is placed.
//    Must be counted, with workAfter.
import assert from "node:assert/strict";
import test from "node:test";
import { overlaps, processView, viewsByInstance } from "./evidence.mjs";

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

// 05zm G: CI 4 on macOS 24. P2#1 held gen 2149 (place 401.62, its marker write returned 427.87) and the marker was
// seen long before that write returned: P6#10 placed gen 2150 (412.21-420.76) and gen 2151 (423.48-427.33), both
// whole inside the old hold. Consecutive generations, passOverLive 0.
const macos24 = (aWal, aRelStart) => {
  const inst = "d".repeat(32);
  const a = view("P2#1", holder("A", 2149, { place: 401.62, lockIn: 401.7, wal: aWal, lockOut: Math.max(...aWal) + 1.1, relStart: aRelStart, relReturned: 427.87 }));
  const bEvents = [
    ...holder("B", 2150, { place: 412.21, lockIn: 412.3, wal: [415], lockOut: 420.2, relStart: 420.3, relReturned: 420.76 }),
    ...holder("B", 2151, { place: 423.48, lockIn: 423.5, wal: [425], lockOut: 427.0, relStart: 427.1, relReturned: 427.33 }),
    { t: 411.9, k: "dir", names: ["g-2149", `g-2149.${inst}.rel`] },
    { t: 412.0, k: "ticket", name: "g-2149", inst, pid: 1 },
  ];
  return { a, b: view("P6#10", bEvents) };
};

test("macOS 24 shape (05zm G): two later holds whole inside the old one, marker seen before its write returned -> not two holders", () => {
  const { a, b } = macos24([404], 405.2);
  assert.equal(b.holds.length, 2);
  assert.equal(overlaps(a, b).length, 0, "counted as two holders though the old holder's marker write had been called before both later tickets");
  const old = overlaps(a, b, "returned");
  assert.equal(old.length, 2, "the measure up to CI 4 counts both later holds");
  assert.ok(old.every((o) => o.workAfter === false));
  assert.match(b.holds[0].basis, /^released/, "the later holder placed g-2150 after seeing g-2149's marker");
  assert.equal(a.holds[0].workAfterRelease, false);
});

test("macOS 24 shape (05zm G), but the old holder writes the WAL after the later ticket -> counted, workAfter", () => {
  // Same, except the old holder still writes the WAL at 413 (after P6#10 placed gen 2150 at 412.21), leaves its locked function at 414.1 and only then
  // starts its marker write.
  const { a, b } = macos24([404, 413], 414.2);
  const now = overlaps(a, b);
  assert.equal(now.length, 1, "the overlap with gen 2150 was not counted");
  assert.equal(now[0].second.gen, 2150);
  assert.equal(now[0].workAfter, true);
});

test("basis: the later holder's judgement of the ticket below (clock-free evidence of the order)", () => {
  const ev = holder("B", 1634, { place: 3.8, lockIn: 3.9, wal: [5], lockOut: 6, relStart: 6.1, relReturned: 6.5 });
  const inst = "c".repeat(32);
  ev.push({ t: 3.5, k: "dir", names: ["g-1633", `g-1633.${inst}.rel`] }, { t: 3.6, k: "ticket", name: "g-1633", inst, pid: 1 });
  const b = view("B", ev);
  assert.match(b.holds[0].basis, /^released/);
});

// ---- 05zzd (outside bundle 2, question 3) ----
const B_AFTER = (place) => holder("B", 11, { place, lockIn: place + 0.1, wal: [place + 1], lockOut: place + 2, relStart: place + 2.1, relReturned: place + 2.4 });

test("05zzd: patch path, the marker written early and the WAL after it -> workAfterRelease, and the overlap is counted", () => {
  // A holds g-10 for a patch write: lockIn (05zzd i, now traced on the patch path too), its marker's write called at
  // 0.5, the WAL written at 5. B places g-11 at 1 (it saw the marker).
  const a = view("A", [
    { t: 0, k: "place", how: "link", name: "g-10", ok: true, dir },
    { t: 0.1, k: "lockIn", gen: 10 },
    { t: 0.8, k: "rel", name: `g-10.${"a".repeat(32)}.rel`, start: 0.5 },
    { t: 5, k: "wal", op: "patch" },
    { t: 5.1, k: "lockOut", gen: 10 },
  ]);
  const b = view("B", B_AFTER(1));
  assert.equal(a.holds.length, 1);
  assert.equal(a.holds[0].workAfterRelease, true);
  assert.equal(a.holds[0].to, 5.1);
  const now = overlaps(a, b);
  assert.equal(now.length, 1);
  assert.equal(now[0].workAfter, true);
});

test("05zzd: the same with no lockIn at all (a trace before 05zzd i): the WAL write in the ticket's window still makes it a hold", () => {
  const a = view("A", [
    { t: 0, k: "place", how: "link", name: "g-10", ok: true, dir },
    { t: 0.8, k: "rel", name: `g-10.${"a".repeat(32)}.rel`, start: 0.5 },
    { t: 5, k: "wal", op: "patch" },
  ]);
  assert.equal(a.holds.length, 1, "a WAL write after the marker, before the next ticket, was not counted as a hold");
  assert.equal(a.holds[0].workAfterRelease, true);
  assert.equal(overlaps(a, view("B", B_AFTER(1))).length, 1);
});

test("05zzd: compaction's rename after the marker (recorded as a WAL write, op compact) -> workAfterRelease, counted", () => {
  const a = view("A", [
    { t: 0, k: "place", how: "link", name: "g-10", ok: true, dir },
    { t: 0.1, k: "lockIn", gen: 10 },
    { t: 0.3, k: "wal", op: "patch" },
    { t: 0.8, k: "rel", name: `g-10.${"a".repeat(32)}.rel`, start: 0.5 },
    { t: 4, k: "wal", op: "compact", from: "wal.jsonl.compact.tmp" },
    { t: 4.1, k: "lockOut", gen: 10 },
  ]);
  assert.equal(a.holds[0].workAfterRelease, true);
  const now = overlaps(a, view("B", B_AFTER(1)));
  assert.equal(now.length, 1);
  assert.equal(now[0].workAfter, true);
});

test("05zzd: a failed try to place (EEXIST) does not end the window: a WAL write after it and after the marker is counted", () => {
  const a = view("A", [
    { t: 0, k: "place", how: "link", name: "g-10", ok: true, dir },
    { t: 0.1, k: "lockIn", gen: 10 },
    { t: 1, k: "wal", op: "patch" },
    { t: 1.1, k: "lockOut", gen: 10 },
    { t: 1.5, k: "rel", name: `g-10.${"a".repeat(32)}.rel`, start: 1.2 },
    { t: 3, k: "place", how: "link", name: "g-12", ok: false, code: "EEXIST" },
    { t: 4, k: "wal", op: "patch" },
  ]);
  assert.equal(a.holds[0].workAfterRelease, true, "the failed place cut the window (05zzd iii: only a placed ticket ends it)");
  assert.equal(overlaps(a, view("B", B_AFTER(2))).length, 1);
});

test("05zzd: correct holds of the patch path (lockIn, WAL, compaction, lockOut, then the marker) -> no overlap, no work after release", () => {
  const a = view("A", [
    { t: 0, k: "place", how: "link", name: "g-10", ok: true, dir },
    { t: 0.1, k: "lockIn", gen: 10 },
    { t: 0.5, k: "wal", op: "patch" },
    { t: 0.7, k: "wal", op: "compact" },
    { t: 0.8, k: "lockOut", gen: 10 },
    { t: 1.4, k: "rel", name: `g-10.${"a".repeat(32)}.rel`, start: 0.9 },
    // the next hold of A: a failed try, then a placed ticket
    { t: 5, k: "place", how: "link", name: "g-12", ok: false, code: "EEXIST" },
    { t: 6, k: "place", how: "link", name: "g-13", ok: true, dir },
    { t: 6.1, k: "lockIn", gen: 13 },
    { t: 6.5, k: "wal", op: "patch" },
    { t: 6.6, k: "lockOut", gen: 13 },
    { t: 7, k: "rel", name: `g-13.${"a".repeat(32)}.rel`, start: 6.7 },
  ]);
  assert.equal(a.holds.length, 2);
  assert.ok(a.holds.every((h) => !h.workAfterRelease));
  assert.equal(a.holds[0].to, 0.9);
  assert.equal(overlaps(a, view("B", B_AFTER(1))).length, 0);
});

test("05zzd: macOS 24 shape stays at 0 with the windows of 05zzd (iii)", () => {
  const { a, b } = macos24([404], 405.2);
  assert.equal(overlaps(a, b).length, 0);
  assert.equal(overlaps(a, b, "returned").length, 2);
  assert.ok(a.holds.every((h) => !h.workAfterRelease) && b.holds.every((h) => !h.workAfterRelease));
});

test("05zzd (iv): a hold that spans two dumps of one child is one hold, joined by child (inst), never by label", () => {
  const relA = { t: 2.3, k: "rel", name: `g-20.${"a".repeat(32)}.rel`, start: 2.1 };
  const d1 = [
    { t: 0, k: "place", how: "link", name: "g-20", ok: true, dir },
    { t: 0.1, k: "lockIn", gen: 20 },
    { t: 1, k: "wal", op: "patch" },
  ];
  const d2 = [{ t: 2, k: "lockOut", gen: 20 }, relA];
  const bEv = holder("B", 21, { place: 2.5, lockIn: 2.6, wal: [3], lockOut: 3.5, relStart: 3.6, relReturned: 3.9 });
  const views = viewsByInstance([
    { inst: 1, label: "P1#1", self: "a".repeat(8), events: d1 },
    { inst: 2, label: "P2#2", self: "b".repeat(8), events: bEv },
    { inst: 1, label: "P1#1", self: "a".repeat(8), events: d2 },
  ]);
  const a = views.find((v) => v.inst === 1).view;
  const b = views.find((v) => v.inst === 2).view;
  assert.equal(a.holds.length, 1);
  assert.equal(a.holds[0].to, 2.1, "the joined hold ends where its marker's write was called");
  assert.equal(overlaps(a, b).length, 0, "joined: no overlap");
  // Read dump by dump (before 05zzd), the first dump's hold has no end and overlaps B.
  assert.equal(overlaps(processView("P1#1", d1), b).length, 1);
  // A real overlap across the boundary: the marker early in dump 1, the WAL written in dump 2.
  const e1 = [
    { t: 0, k: "place", how: "link", name: "g-20", ok: true, dir },
    { t: 0.1, k: "lockIn", gen: 20 },
    { t: 0.6, k: "rel", name: `g-20.${"a".repeat(32)}.rel`, start: 0.5 },
  ];
  const e2 = [{ t: 5, k: "wal", op: "patch" }, { t: 5.1, k: "lockOut", gen: 20 }];
  const joined = viewsByInstance([
    { inst: 1, label: "P1#1", events: e1 },
    { inst: 1, label: "P1#1", events: e2 },
  ])[0].view;
  assert.equal(joined.holds[0].workAfterRelease, true, "joined: the work after the marker is seen");
  assert.equal(processView("P1#1", e2).holds.length, 0, "dump 2 alone has no ticket: the work after the marker was lost");
  // A child restarted after a kill keeps its label but is another inst: never joined.
  const restarted = viewsByInstance([
    { inst: 1, label: "P1", events: d1 },
    { inst: 3, label: "P1", events: d2 },
  ]);
  assert.equal(restarted.length, 2);
});

test("an old trace without the marker write's start still ends the hold where the write returned", () => {
  const ev = holder("A", 7, { place: 0, lockIn: 0.1, wal: [1], lockOut: 2, relStart: undefined, relReturned: 3 });
  const a = view("A", ev);
  assert.equal(a.holds[0].to, 3);
});
