/**
 * P0-3 A (0.4.7): on Windows the lock calls a holder dead after ONE failed connect (ENOENT) to the holder's pipe,
 * although the holder's pid exists (walLock.ts judgeHolder: `if (r === "enoent") return "dead";`). A LIVING holder's
 * pipe can answer ENOENT (in a restricted sandbox: the 5th connect on; on plain Windows: when many connects arrive at
 * once on a busy PC; relay 45a, part A). Then a second process takes the lock while the first is still inside it.
 *
 * These tests do not depend on such an environment: the waiting process loads a preload that makes its own connect to
 * a `\\.\pipe\foundry-x402-*` pipe fail with ENOENT. The holder is a real, living child process that holds the lock;
 * its pipe, its pid and the lock folder are real. Windows only: the code under test is the win32 branch of the judge.
 *
 * RED on 0.4.7 (42ef51c): the tests marked RED fail until the lock stops reading that answer as proof of death.
 * The control tests pass on 0.4.7 and must keep passing after the fix.
 *
 * 0.4.8 (build-30): the judge answers "unverifiable" for ENOENT while the pid exists. The RED tests name the code
 * that follows from it (they allowed two codes before the fix was chosen). The second group below (build-30b) says,
 * answer by answer, what the waiter is told while the holder's pid exists: only ENOENT on every probe of the wait is
 * "cannot be checked"; another error, no answer within the probe's 1 s, or any mix is WAL_LOCK_BUSY. In no case is
 * the lock taken.
 */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const PKG = join(REPO, "packages", "x402-safe-fetch");
const CHILD = join(HERE, "walLock", "child.mjs"); // the lock tests' own child (IPC only)
const PIPE_ANSWER = join(HERE, "p03Lock", "pipe-answer-preload.mjs");
const IS_WIN = process.platform === "win32";

let BUILD = "";
let WORK = "";
const children: ChildProcess[] = [];
let seq = 0;

interface Child {
  pid: number;
  instanceId: string;
  run(op: Record<string, unknown>): Promise<any>;
  held(id: string): Promise<any>;
  release(id: string): void;
}

function spawnChild(opts: { env?: Record<string, string>; execArgv?: string[] } = {}): Promise<Child> {
  const proc = spawn(process.execPath, [...(opts.execArgv ?? []), CHILD, BUILD], {
    stdio: ["ignore", "inherit", "inherit", "ipc"],
    env: { ...process.env, ...(opts.env ?? {}) },
  });
  children.push(proc);
  const done = new Map<string, (x: any) => void>();
  const held = new Map<string, (x: any) => void>();
  const heldSeen = new Map<string, any>();
  return new Promise((resolve, reject) => {
    proc.once("error", reject);
    proc.on("message", (m: any) => {
      if (m.t === "ready") {
        resolve({
          pid: m.pid,
          instanceId: m.instanceId,
          run(op) {
            const id = `op${++seq}`;
            return new Promise((res) => {
              done.set(id, res);
              proc.send({ cmd: "run", id, ...op });
            }) as Promise<any>;
          },
          held(id) {
            if (heldSeen.has(id)) return Promise.resolve(heldSeen.get(id));
            return new Promise((res) => held.set(id, res));
          },
          release(id) {
            proc.send({ cmd: "release", id });
          },
        });
      } else if (m.t === "held") {
        heldSeen.set(m.id, m);
        held.get(m.id)?.(m);
      } else if (m.t === "done") {
        done.get(m.id)?.(m);
      }
    });
  });
}

function newWal(name: string) {
  return join(mkdtempSync(join(WORK, `${name}-`)), "wal.jsonl");
}
const lockDirOf = (wal: string) => `${wal}.lock.d`;
const ticketNames = (wal: string) => readdirSync(lockDirOf(wal)).sort();
const readTicket = (wal: string, gen: number) => JSON.parse(readFileSync(join(lockDirOf(wal), `g-${gen}`), "utf8"));

/** A child that has read its own identity once (a lock on a private WAL), as a long-running process would have. */
async function startChild(opts: { env?: Record<string, string>; execArgv?: string[] } = {}): Promise<Child> {
  const c = await spawnChild(opts);
  const r = await c.run({ op: "lock", wal: newWal("warm"), diskWaitMs: 0 });
  if (!r.ok) throw new Error(`warm-up lock failed: ${JSON.stringify(r)}`);
  return c;
}

/** Starts a lock op and returns its id-bound promises (the op id is assigned inside run()). */
function startLock(c: Child, op: Record<string, unknown>) {
  const id = `op${seq + 1}`;
  const done = c.run({ op: "lock", ...op });
  return { id, done, held: () => c.held(id) };
}

/**
 * A waiting process whose probes of another process's pipe get `answer` ("" = the real connect; a list with commas
 * gives the n-th probe the n-th answer and repeats the last one: see the preload).
 */
function startWaiter(answer: string, log: string) {
  return startChild({
    execArgv: ["--import", pathToFileURL(PIPE_ANSWER).href],
    env: { P03_PIPE_ANSWER: answer, P03_PIPE_LOG: log },
  });
}
const probesIn = (log: string): { pipe: string; answer: string }[] =>
  existsSync(log)
    ? readFileSync(log, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l))
    : [];

beforeAll(() => {
  if (!IS_WIN) return; // nothing below runs elsewhere
  WORK = mkdtempSync(join(tmpdir(), "p03-lock-"));
  BUILD = join(WORK, "build");
  execFileSync(process.execPath, [
    join(REPO, "node_modules", "typescript", "bin", "tsc"),
    "-p",
    join(PKG, "tsconfig.build.json"),
    "--outDir",
    BUILD,
  ]);
  writeFileSync(join(BUILD, "package.json"), JSON.stringify({ type: "module" }));
}, 120_000);

afterEach(async () => {
  await Promise.all(
    children.splice(0).map(
      (p) =>
        new Promise<void>((res) => {
          if (p.exitCode !== null || p.signalCode !== null) return res();
          p.once("exit", () => res());
          p.kill("SIGKILL");
        }),
    ),
  );
});

afterAll(() => {
  if (!WORK) return;
  try {
    rmSync(WORK, { recursive: true, force: true });
  } catch {}
});

describe.runIf(IS_WIN)("P0-3 A: Windows, a living holder whose pipe probe answers ENOENT", { timeout: 30_000 }, () => {
  it("(control) the real probe: a living holder is refused to the waiter (WAL_LOCK_BUSY), and it keeps the lock", async () => {
    const wal = newWal("control");
    const log = join(dirname(wal), "probes.jsonl");
    const a = await startChild();
    const b = await startWaiter("", log);
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    // the preload was in the way of every probe of A's pipe, and let each one through
    const probes = probesIn(log).filter((p) => p.pipe === readTicket(wal, h.gen).pipe);
    expect(probes.length).toBeGreaterThan(0);
    expect(probes.every((p) => p.answer === "real")).toBe(true);
    a.release(hold.id);
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
  });

  it("(RED on 0.4.7) the waiter is refused while the holder lives, although its probe of the holder's pipe answers ENOENT", async () => {
    const wal = newWal("enoent");
    const log = join(dirname(wal), "probes.jsonl");
    const a = await startChild();
    const b = await startWaiter("ENOENT", log);
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const ticket = readTicket(wal, h.gen);
    // The holder is alive: its pid exists and its pipe is listening (a real connect from this process succeeds).
    expect(() => process.kill(ticket.pid, 0)).not.toThrow();
    expect(ticket.pid).toBe(a.pid);

    const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });

    // What the waiter's probes were given: ENOENT for the holder's pipe, every time.
    const given = probesIn(log).filter((p) => p.pipe === ticket.pipe).map((p) => p.answer);
    expect(given.length).toBeGreaterThan(0);
    expect(new Set(given)).toEqual(new Set(["ENOENT"]));
    // The promise: a living holder is never passed over. 0.4.7 gives { ok: true, gen: h.gen + 1 } here.
    expect({ ok: r.ok, gen: r.gen ?? null }, `the waiter took the lock of a living holder (the holder has gen ${h.gen})`).toEqual({ ok: false, gen: null });
    // 0.4.8: every probe of the wait ended in ENOENT, so the one answer is "cannot be checked" (never "try again",
    // which would hide a dead holder whose pid another process has, and never the lock).
    expect(r.code).toBe("WAL_LOCK_HOLDER_UNVERIFIABLE");
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`]);
    a.release(hold.id);
    // 0.4.7: stillHeld is false (the holder finds, at its end, that it lost the lock while it was inside).
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
  });

  it("(RED on 0.4.7) two processes are never inside the lock at once: the waiter does not enter before the living holder leaves", async () => {
    const wal = newWal("overlap");
    const log = join(dirname(wal), "probes.jsonl");
    const a = await startChild();
    const b = await startWaiter("ENOENT", log);
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const ticket = readTicket(wal, h.gen);
    // The holder is alive: the ticket names its pid, and that pid exists.
    expect(() => process.kill(ticket.pid, 0)).not.toThrow();
    expect(ticket.pid).toBe(a.pid);

    const second = startLock(b, { wal, waitRelease: true, diskWaitMs: 600 });
    const first = await Promise.race([
      second.held().then((m) => ({ what: "entered" as const, gen: m.gen })),
      second.done.then((d) => ({ what: "answered" as const, ok: d.ok, code: d.code })),
    ]);
    // 0.4.7: { what: "entered", gen: h.gen + 1 } while A (alive, not released) is still inside with gen h.gen.
    const insideAtOnce = first.what === "entered" ? [`A gen ${h.gen} (pid ${a.pid})`, `B gen ${first.gen} (pid ${b.pid})`] : [`A gen ${h.gen} (pid ${a.pid})`];
    if (first.what === "entered") b.release(second.id);
    a.release(hold.id);
    await Promise.all([hold.done, second.done]);
    // What the waiter's probe was given: ENOENT for the holder's pipe (so this test did put its answer in the way).
    expect(probesIn(log).some((p) => p.pipe === ticket.pipe && p.answer === "ENOENT")).toBe(true);
    expect(insideAtOnce, "processes inside the lock at the same time").toHaveLength(1);
    expect(first).toMatchObject({ what: "answered", ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`]);
  });

  it("(control) a holder that really died (its pid is gone) is still passed over, also when the pipe probe would answer ENOENT", async () => {
    const wal = newWal("dead");
    const log = join(dirname(wal), "probes.jsonl");
    const a = await startChild();
    const b = await startWaiter("ENOENT", log);
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    // kill A and wait until its pid is gone
    const proc = children.find((p) => p.pid === a.pid)!;
    await new Promise<void>((res) => {
      proc.once("exit", () => res());
      proc.kill("SIGKILL");
    });
    const r = await b.run({ op: "lock", wal, diskWaitMs: 5000 });
    expect(r).toMatchObject({ ok: true, gen: h.gen + 1 });
  });
});

/**
 * 0.4.8 (build-30b). The holder is alive and holds the lock; only what the waiter's probes of its pipe are given
 * changes. `answers` is the preload's list (the last one repeats). `given` is what must be in the preload's log for
 * the holder's pipe, so each test shows that its answers were really in the way.
 *
 * Why these are here: with the judge changed to "connected is alive, anything else cannot be checked", the tests of
 * build-30 all passed. "Cannot be checked" tells a person to follow the lock recovery steps; a pipe that is busy, or
 * that this process may not open, is no reason for that.
 */
describe.runIf(IS_WIN)("P0-3 A: Windows, what the waiter is told for each answer of a living holder's pipe", { timeout: 30_000 }, () => {
  const cases: { name: string; answers: string; code: string; given: string[] }[] = [
    {
      name: "another error than ENOENT on every probe (EACCES)",
      answers: "EACCES",
      code: "WAL_LOCK_BUSY",
      given: ["EACCES"],
    },
    {
      name: "no answer within the probe's 1 s on every probe (the pipe is busy)",
      answers: "NOANSWER",
      code: "WAL_LOCK_BUSY",
      given: ["NOANSWER"],
    },
    {
      // A restricted sandbox answers like this from its fifth connect on; one probe of the real pipe is enough here.
      name: "the real pipe first, then ENOENT for good (as in a restricted sandbox)",
      answers: "real,ENOENT",
      code: "WAL_LOCK_BUSY",
      given: ["ENOENT", "real"],
    },
    {
      name: "ENOENT first, the real pipe later",
      answers: "ENOENT,ENOENT,real",
      code: "WAL_LOCK_BUSY",
      given: ["ENOENT", "real"],
    },
    {
      name: "ENOENT first, then no answer",
      answers: "ENOENT,NOANSWER",
      code: "WAL_LOCK_BUSY",
      given: ["ENOENT", "NOANSWER"],
    },
    {
      name: "ENOENT first, then another error",
      answers: "ENOENT,EACCES",
      code: "WAL_LOCK_BUSY",
      given: ["EACCES", "ENOENT"],
    },
  ];
  for (const c of cases) {
    it(`${c.name}: ${c.code}, and the holder keeps the lock`, async () => {
      const wal = newWal("answers");
      const log = join(dirname(wal), "probes.jsonl");
      const a = await startChild();
      const b = await startWaiter(c.answers, log);
      const hold = startLock(a, { wal, waitRelease: true });
      const h = await hold.held();
      const ticket = readTicket(wal, h.gen);
      expect(() => process.kill(ticket.pid, 0)).not.toThrow(); // the holder's pid exists

      // 2 s: room for the probes each list needs (three at most), also on a busy PC. "real" is a probe let through
      // to the holder's real pipe: whether it connected is not checked, and the code is the same either way.
      const r = await b.run({ op: "lock", wal, diskWaitMs: 2000 });

      const given = probesIn(log).filter((p) => p.pipe === ticket.pipe).map((p) => p.answer);
      expect([...new Set(given)].sort()).toEqual(c.given);
      expect({ ok: r.ok, gen: r.gen ?? null }).toEqual({ ok: false, gen: null });
      expect(r.code).toBe(c.code);
      expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`]);
      a.release(hold.id);
      expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    });
  }
});
