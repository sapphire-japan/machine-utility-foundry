/**
 * P0-2 stage 1: the cross-process WAL lock (packages/x402-safe-fetch/src/walLock.ts).
 * Every test runs real child processes against one lock directory. Letters follow 03-design.md section 8.
 */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const PKG = join(REPO, "packages", "x402-safe-fetch");
const CHILD = join(HERE, "walLock", "child.mjs");
const NO_LINK = join(HERE, "walLock", "no-link-preload.mjs");
const HOLD_FOREVER = join(HERE, "walLock", "hold-forever.mjs");
const NO_SPAWN = join(HERE, "walLock", "no-spawn-preload.mjs");
const FAIL_REL = join(HERE, "walLock", "fail-rel-preload.mjs");
const EMPTY_TICKET = join(HERE, "walLock", "empty-ticket-preload.mjs");
const STALE = join(HERE, "walLock", "stale-view-preload.mjs");
const FLAKY_READBACK = join(HERE, "walLock", "flaky-readback-preload.mjs");
const FAKE_LINUX = join(HERE, "walLock", "fake-linux-preload.mjs");
const CLOCK_BACK = join(HERE, "walLock", "clock-back-preload.mjs");
const PIPE_ANSWER = join(HERE, "p03Lock", "pipe-answer-preload.mjs");
const KILL_ANSWER = join(HERE, "p03Lock", "kill-answer-preload.mjs");
const BOOT_SEC = join(HERE, "p03Lock", "boot-sec-preload.mjs");
const IS_WIN = process.platform === "win32";

let BUILD = "";
let WORK = "";
const children: ChildProcess[] = [];

interface Child {
  proc: ChildProcess;
  pid: number;
  instanceId: string;
  run(op: Record<string, unknown>): Promise<any>;
  held(id: string): Promise<any>;
  release(id: string): void;
  kill(): Promise<void>;
}

let seq = 0;
/**
 * Starts a child and lets it read its own identity once (a lock on a private WAL), as a long-running
 * process would have, so that timings in the tests measure only the lock. `warm: false` skips that.
 */
async function startChild(opts: { env?: Record<string, string>; execArgv?: string[]; warm?: boolean } = {}): Promise<Child> {
  const c = await spawnChild(opts);
  if (opts.warm !== false) {
    const r = await c.run({ op: "lock", wal: newWal("warm"), diskWaitMs: 0 });
    if (!r.ok) throw new Error(`warm-up lock failed: ${JSON.stringify(r)}`);
  }
  return c;
}

function spawnChild(opts: { env?: Record<string, string>; execArgv?: string[] }): Promise<Child> {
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
          proc,
          pid: m.pid,
          instanceId: m.instanceId,
          run(op) {
            const id = `op${++seq}`;
            return new Promise((res) => {
              done.set(id, res);
              proc.send({ cmd: "run", id, ...op });
            }).then((r) => r) as Promise<any>;
          },
          held(id) {
            if (heldSeen.has(id)) return Promise.resolve(heldSeen.get(id));
            return new Promise((res) => held.set(id, res));
          },
          release(id) {
            proc.send({ cmd: "release", id });
          },
          kill() {
            return new Promise((res) => {
              if (proc.exitCode !== null || proc.signalCode !== null) return res();
              proc.once("exit", () => res());
              proc.kill("SIGKILL");
            });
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

/** Starts a lock op and returns its id-bound promises (the op id is assigned inside run()). */
function startLock(c: Child, op: Record<string, unknown>) {
  const id = `op${seq + 1}`;
  const done = c.run({ op: "lock", ...op });
  return { id, done, held: () => c.held(id) };
}

function newWal(name: string) {
  const dir = mkdtempSync(join(WORK, `${name}-`));
  return join(dir, "wal.jsonl");
}
const lockDirOf = (wal: string) => `${wal}.lock.d`;
const ticketNames = (wal: string) => readdirSync(lockDirOf(wal)).sort();
const readTicket = (wal: string, gen: number) => JSON.parse(readFileSync(join(lockDirOf(wal), `g-${gen}`), "utf8"));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A real ticket of this machine (identity fields as a live process writes them). */
async function realIdentity(): Promise<Record<string, unknown>> {
  const wal = newWal("identity");
  const c = await startChild();
  const r = await c.run({ op: "lock", wal });
  expect(r.ok).toBe(true);
  const t = readTicket(wal, r.gen);
  await c.kill();
  return t;
}

/** A pid that certainly does not exist any more. */
async function deadPid(): Promise<number> {
  const p = spawn(process.execPath, ["-e", "0"], { stdio: "ignore" });
  const pid = p.pid!;
  await new Promise((r) => p.once("exit", r));
  await sleep(100);
  return pid;
}

/**
 * A child that, once armed, decides which ticket to place and then stops just before placing it
 * (at "link" or at "tmpwrite") until `resume()`: its view of the folder goes stale in between.
 */
async function startStaleChild(wal: string, at: "link" | "tmpwrite") {
  const flag = join(dirname(wal), "pause.flag");
  const marker = join(dirname(wal), "paused.json");
  const c = await startChild({
    execArgv: ["--import", pathToFileURL(STALE).href],
    env: { P02_PAUSE_FLAG: flag, P02_PAUSED: marker, P02_PAUSE_AT: at },
  });
  return {
    c,
    armPause: () => writeFileSync(flag, ""),
    /** The folder as it was when the child stopped (it has already decided its generation). */
    async pausedView(): Promise<string[]> {
      for (let i = 0; i < 250 && !existsSync(marker); i++) await sleep(20);
      return JSON.parse(readFileSync(marker, "utf8")).names;
    },
    resume: () => rmSync(flag, { force: true }),
  };
}

async function diagEvents(c: Child, event: string): Promise<{ event: string; exceptionType: string }[]> {
  const d = await c.run({ op: "diag" });
  return d.events.filter((e: any) => e.event === event);
}

function writeTicket(wal: string, gen: number, ticket: Record<string, unknown> | string) {
  const body = typeof ticket === "string" ? ticket : JSON.stringify({ ...ticket, gen });
  mkdirSync(lockDirOf(wal), { recursive: true });
  writeFileSync(join(lockDirOf(wal), `g-${gen}`), body);
}

beforeAll(() => {
  WORK = mkdtempSync(join(tmpdir(), "p02-walLock-"));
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
  try {
    rmSync(WORK, { recursive: true, force: true });
  } catch {}
});

// Each child reads its identity once (reg.exe alone can take 2 s on a busy Windows PC), so tests get 30 s.
describe("P0-2 stage 1: cross-process WAL lock", { timeout: 30_000 }, () => {
  it("(e)(f) sequential use: release markers carry the holder's instanceId; only tickets >= 2 older are cleaned", async () => {
    const wal = newWal("seq");
    const a = await startChild();
    for (let i = 0; i < 5; i++) expect((await a.run({ op: "lock", wal })).ok).toBe(true);
    const names = ticketNames(wal);
    expect(names).toEqual([`g-4`, `g-4.${a.instanceId}.rel`, `g-5`, `g-5.${a.instanceId}.rel`].sort());
    expect(readTicket(wal, 5).instanceId).toBe(a.instanceId);
  });

  it("(f) an exception inside the lock still releases it", async () => {
    const wal = newWal("throw");
    const a = await startChild();
    const b = await startChild();
    expect(await a.run({ op: "lock", wal, throwInside: true })).toMatchObject({ ok: false, code: "TEST_BOOM" });
    const r = await b.run({ op: "lock", wal, diskWaitMs: 300 });
    expect(r.ok).toBe(true);
    expect(r.ms).toBeLessThan(1000);
  });

  it("(j4) taking the same lock from inside it fails at once, and the outer call still releases", async () => {
    const wal = newWal("reentrant");
    const a = await startChild();
    const b = await startChild();
    const r = await a.run({ op: "lock", wal, reentrant: true });
    expect(r).toMatchObject({ ok: true, innerCode: "WAL_LOCK_REENTRANT", stillHeld: true });
    expect(r.ms).toBeLessThan(3000);
    expect((await b.run({ op: "lock", wal, diskWaitMs: 300 })).ok).toBe(true);
  });

  it("(b) a live holder is never taken over; the default wait is 5 s, then WAL_LOCK_BUSY", async () => {
    const wal = newWal("live");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    await hold.held();
    const r = await b.run({ op: "lock", wal });
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    expect(r.ms).toBeGreaterThanOrEqual(4900);
    a.release(hold.id);
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    expect((await b.run({ op: "lock", wal, diskWaitMs: 300 })).ok).toBe(true);
  }, 30_000);

  it("(b) a frozen live holder (blocked event loop) is not taken over", async () => {
    const wal = newWal("frozen");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, freezeMs: 4000 });
    await hold.held();
    const r = await b.run({ op: "lock", wal, diskWaitMs: 2500 });
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    expect((await b.run({ op: "lock", wal, diskWaitMs: 300 })).ok).toBe(true);
  }, 30_000);

  it("(a) a holder killed with SIGKILL is detected as dead and the next process takes the next generation", async () => {
    const wal = newWal("killed");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    await a.kill();
    const r = await b.run({ op: "lock", wal, diskWaitMs: 5000 });
    expect(r).toMatchObject({ ok: true, gen: h.gen + 1 });
  }, 30_000);

  it("(a2) ten processes finding the same dead holder: hold intervals never overlap and generations are unique", async () => {
    const wal = newWal("race");
    const a = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const racers = await Promise.all(Array.from({ length: 10 }, () => startChild()));
    await a.kill();
    const results = await Promise.all(racers.map((c) => c.run({ op: "lock", wal, holdMs: 40, diskWaitMs: 30_000 })));
    expect(results.every((r) => r.ok)).toBe(true);
    const gens = results.map((r) => r.gen).sort((x, y) => x - y);
    expect(new Set(gens).size).toBe(10);
    expect(gens[0]).toBeGreaterThan(h.gen);
    const iv = results.map((r) => [r.startAt, r.endAt] as const).sort((x, y) => x[0] - y[0]);
    for (let i = 1; i < iv.length; i++) expect(iv[i]![0]).toBeGreaterThanOrEqual(iv[i - 1]![1]);
  }, 60_000);

  it("(c) an unreadable ticket is never taken over and is reported as WAL_LOCK_HOLDER_UNVERIFIABLE", async () => {
    const wal = newWal("unreadable");
    const b = await startChild();
    await b.run({ op: "paths", wals: [wal] });
    writeTicket(wal, 1, "{not json");
    const r = await b.run({ op: "lock", wal, diskWaitMs: 800 });
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    expect(r.ms).toBeGreaterThanOrEqual(800);
    expect(ticketNames(wal)).toEqual(["g-1"]);
  });

  it("(c2) tickets from another place (other kernel, platform, or missing identity) are never taken over; a person can clear them", async () => {
    const id = await realIdentity();
    const pid = await deadPid();
    const variants: Record<string, Record<string, unknown>> = {
      otherPlatform: { ...id, pid, platform: IS_WIN ? "linux" : "win32" },
      missingKernel: { ...id, pid, kernelId: undefined, machineGuid: undefined, bootSec: undefined },
      ...(IS_WIN
        ? {
            otherMachine: { ...id, pid, machineGuid: "00000000-0000-0000-0000-000000000000" },
            beforeReboot: { ...id, pid, bootSec: (id.bootSec as number) - 3600 },
          }
        : { otherKernel: { ...id, pid, kernelId: "00000000-0000-0000-0000-000000000000" } }),
    };
    const b = await startChild();
    for (const [name, t] of Object.entries(variants)) {
      const wal = newWal(`other-${name}`);
      await b.run({ op: "paths", wals: [wal] });
      writeTicket(wal, 7, { ...t, instanceId: "a".repeat(32) });
      const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
      expect(r, name).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
      expect(JSON.stringify(r), name).not.toContain(".lock.d");
      rmSync(lockDirOf(wal), { recursive: true, force: true }); // the person's recovery step
      expect((await b.run({ op: "lock", wal, diskWaitMs: 300 })).ok, name).toBe(true);
    }
  }, 60_000);

  it("(c2 sanity) the same ticket from THIS place with a dead pid IS taken over", async () => {
    const id = await realIdentity();
    const wal = newWal("sameplace-dead");
    const b = await startChild();
    await b.run({ op: "paths", wals: [wal] });
    writeTicket(wal, 3, { ...id, pid: await deadPid(), instanceId: "b".repeat(32) });
    expect(await b.run({ op: "lock", wal, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: 4 });
  });

  // 0.4.8 (build-30b). On Windows "the same place" is the machine and its boot time, and the boot time is the wall
  // clock minus the uptime: once the wall clock has been set by more than a few seconds, a ticket written before that
  // reads as "from another place", and that is asked BEFORE the pid. So a ticket of a holder that died is then never
  // passed over, although no process has its pid any more. This is why the README does not say that such a refusal
  // always ends once the pid is gone. (Linux and macOS do not use the wall clock for this.)
  it.runIf(IS_WIN)("(c4) Windows: the wall clock is set after a holder died holding the lock: its ticket is not passed over although its pid is gone; a person clears it", async () => {
    const flag = join(dirname(newWal("clock-flag")), "clock-back.flag");
    const b = await startChild({ execArgv: ["--import", pathToFileURL(CLOCK_BACK).href], env: { P02_CLOCK_BACK_FLAG: flag } });

    // With the clock as it was, B passes over a dead holder (the pid is gone: ESRCH).
    const wal0 = newWal("clock-before");
    const a0 = await startChild();
    const h0 = await startLock(a0, { wal: wal0, waitRelease: true }).held();
    await a0.kill();
    expect(await b.run({ op: "lock", wal: wal0, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: h0.gen + 1 });

    // Another holder dies holding its lock; then B's wall clock goes back 10 minutes (the preload: from 100 ms after
    // B's first reading of the clock once the flag file exists).
    const wal = newWal("clock-after");
    const a = await startChild();
    const h = await startLock(a, { wal, waitRelease: true }).held();
    await a.kill();
    expect(() => process.kill(a.pid, 0)).toThrow(); // no process has that pid
    writeFileSync(flag, "");
    expect((await b.run({ op: "lock", wal: newWal("clock-arm"), diskWaitMs: 0 })).ok).toBe(true);
    await sleep(300);

    const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`]);
    rmSync(lockDirOf(wal), { recursive: true, force: true }); // the person's recovery step
    expect((await b.run({ op: "lock", wal, diskWaitMs: 300 })).ok).toBe(true);
  }, 60_000);

  // 0.4.8 (P0-3 A, build-30b). The same reason reaches a lock that its holder RELEASED: the ticket of a holder that
  // died before stays one below the top until the lock has been taken twice more, and a ticket below a released one
  // is judged like any other (liveYounger). With the clock as it was it is "dead" and skipped; after the clock was
  // set it reads as "from another place" and holds everyone back. This is why the README says that the refusal
  // "usually" ends once the holder releases the lock.
  it.runIf(IS_WIN)("(c5) Windows: the wall clock is set while the ticket of a holder that died is below the top: the lock stays refused after its living holder released it; a person clears it", async () => {
    const flag = join(dirname(newWal("clock-flag")), "clock-back.flag");
    const b = await startChild({ execArgv: ["--import", pathToFileURL(CLOCK_BACK).href], env: { P02_CLOCK_BACK_FLAG: flag } });
    /** X dies holding the lock (its pid is gone), then a living A takes it over X's ticket and holds it. */
    const diedThenTaken = async (name: string) => {
      const wal = newWal(name);
      const x = await startChild();
      const hx = await startLock(x, { wal, waitRelease: true }).held();
      await x.kill();
      expect(() => process.kill(x.pid, 0)).toThrow();
      const a = await startChild();
      const hold = startLock(a, { wal, waitRelease: true, diskWaitMs: 5000 });
      expect((await hold.held()).gen).toBe(hx.gen + 1);
      const release = async () => {
        a.release(hold.id);
        expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
        // A's ticket has its release marker, and X's ticket is still below it
        expect(ticketNames(wal).sort()).toEqual(expect.arrayContaining([`g-${hx.gen}`, `g-${hx.gen + 1}`]));
        expect(ticketNames(wal).some((n) => n.startsWith(`g-${hx.gen + 1}.`) && n.endsWith(".rel"))).toBe(true);
      };
      return { wal, topGen: hx.gen + 1, release };
    };

    // With the clock as it was: once A has released, B takes the lock.
    const before = await diedThenTaken("clock-released-before");
    await before.release();
    expect(await b.run({ op: "lock", wal: before.wal, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: before.topGen + 1 });

    // The same, but B's wall clock goes back 10 minutes while A holds.
    const after = await diedThenTaken("clock-released-after");
    writeFileSync(flag, "");
    expect((await b.run({ op: "lock", wal: newWal("clock-arm"), diskWaitMs: 0 })).ok).toBe(true);
    await sleep(300);
    await after.release();
    const r = await b.run({ op: "lock", wal: after.wal, diskWaitMs: 600 });
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    rmSync(lockDirOf(after.wal), { recursive: true, force: true }); // the person's recovery step
    expect((await b.run({ op: "lock", wal: after.wal, diskWaitMs: 300 })).ok).toBe(true);
  }, 60_000);

  // 0.4.8 (build-31c). (c4) and (c5) set the clock by 10 minutes, so they pass with any small allowance: with 0 as
  // well as with 2. This one holds the allowance itself (WIN_BOOT_TOLERANCE_SEC = 2): a ticket whose boot time is up
  // to 2 seconds off is still "from this place", one that is 3 seconds off is not. The waiter's own reading of the
  // boot time is fixed by the preload, and the tickets are written by hand: a real reading is the rounded difference
  // of two clocks, so two readings could come out one second apart by themselves (see the preload; not seen on the PC
  // this was written on), and with real readings the edge between 2 and 3 seconds could flicker.
  it.runIf(IS_WIN)("(c6) Windows: a boot time up to 2 seconds off is still this place (a dead holder's ticket is passed over); 3 seconds off is not (refused)", async () => {
    const id = await realIdentity();
    const bootSec = id.bootSec as number;
    expect(Number.isInteger(bootSec)).toBe(true);
    const b = await startChild({ execArgv: ["--import", pathToFileURL(BOOT_SEC).href], env: { P03_BOOT_SEC: String(bootSec) } });
    const got: Record<string, string> = {};
    for (const off of [0, 1, -1, 2, -2, 3, -3]) {
      const wal = newWal(`boot-off-${off}`);
      await b.run({ op: "paths", wals: [wal] });
      const inst = "e".repeat(32);
      writeTicket(wal, 3, { ...id, pid: await deadPid(), instanceId: inst, pipe: `\\\\.\\pipe\\foundry-x402-${inst}`, bootSec: bootSec + off });
      const r = await b.run({ op: "lock", wal, diskWaitMs: Math.abs(off) <= 2 ? 3000 : 600 });
      got[String(off)] = r.ok ? `taken as g-${r.gen}` : r.code;
      if (!r.ok) expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n)), `off by ${off}`).toEqual(["g-3"]);
    }
    expect(got).toEqual({
      "0": "taken as g-4",
      "1": "taken as g-4",
      "-1": "taken as g-4",
      "2": "taken as g-4",
      "-2": "taken as g-4",
      "3": "WAL_LOCK_HOLDER_UNVERIFIABLE",
      "-3": "WAL_LOCK_HOLDER_UNVERIFIABLE",
    });
  }, 60_000);

  // build-33 (relay 49, L3). The boot time is read to the NEAREST second, and the allowance of 2 seconds is counted
  // from that. (c6) puts the waiter's reading a quarter second past a whole second, where "to the nearest" and "cut
  // off" give the same second, so it does not hold which of the two it is. Here the reading is three quarters past S:
  // to the nearest second that is S+1.
  it.runIf(IS_WIN)("(c7) Windows: a boot time three quarters of a second past S reads as S+1: tickets at S-1 and S+3 are this place, at S-2 and S+4 not", async () => {
    const id = await realIdentity();
    const bootSec = id.bootSec as number;
    expect(Number.isInteger(bootSec)).toBe(true);
    const b = await startChild({ execArgv: ["--import", pathToFileURL(BOOT_SEC).href], env: { P03_BOOT_SEC: String(bootSec), P03_BOOT_MS: "750" } });
    const got: Record<string, string> = {};
    for (const off of [-1, 3, -2, 4]) {
      const wal = newWal(`boot-read-off-${off}`);
      await b.run({ op: "paths", wals: [wal] });
      const inst = "e".repeat(32);
      writeTicket(wal, 3, { ...id, pid: await deadPid(), instanceId: inst, pipe: `\\\\.\\pipe\\foundry-x402-${inst}`, bootSec: bootSec + off });
      const r = await b.run({ op: "lock", wal, diskWaitMs: off === -1 || off === 3 ? 3000 : 600 });
      got[String(off)] = r.ok ? `taken as g-${r.gen}` : r.code;
    }
    expect(got).toEqual({
      "-1": "taken as g-4",
      "3": "taken as g-4",
      "-2": "WAL_LOCK_HOLDER_UNVERIFIABLE",
      "4": "WAL_LOCK_HOLDER_UNVERIFIABLE",
    });
  }, 60_000);

  it("(c3) a process that cannot learn its own identity still pays, but never declares another holder dead", async () => {
    const id = await realIdentity();
    const b = await startChild({ execArgv: ["--import", pathToFileURL(NO_SPAWN).href] });
    const free = newWal("noid-free");
    expect((await b.run({ op: "lock", wal: free, diskWaitMs: 300 })).ok).toBe(true);
    const wal = newWal("noid-dead");
    await b.run({ op: "paths", wals: [wal] });
    writeTicket(wal, 2, { ...id, pid: await deadPid(), instanceId: "c".repeat(32) });
    const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
    if (IS_WIN || process.platform === "darwin") {
      expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    } else {
      // Linux reads its identity from /proc without child processes, so it is still known.
      expect(r.ok).toBe(true);
    }
  }, 30_000);

  it("(d) PID reuse: a live unrelated process with the ticket's pid is recognised as not the holder (Linux, macOS); on Windows the ticket is kept until that process ends", async () => {
    const id = await realIdentity();
    const sleeper = spawn(process.execPath, ["-e", "setTimeout(()=>{},60000)"], { stdio: "ignore" });
    children.push(sleeper);
    const wal = newWal("pidreuse");
    const b = await startChild();
    await b.run({ op: "paths", wals: [wal] });
    const reuse: Record<string, unknown> = { ...id, pid: sleeper.pid, instanceId: "d".repeat(32) };
    if (IS_WIN) reuse.pipe = `\\\\.\\pipe\\foundry-x402-${"d".repeat(32)}`;
    if (process.platform === "linux") reuse.startTicks = "1";
    if (process.platform === "darwin") reuse.lstart = "Thu Jan 1 00:00:00 1970";
    writeTicket(wal, 5, reuse);
    if (IS_WIN) {
      // 0.4.8 (P0-3 A), changed on purpose. Up to 0.4.7 this ticket was taken (gen 6): the pid exists, the pipe the
      // ticket names answers ENOENT, and that was read as "the holder is dead, the pid is someone else's now". But
      // the pipe of a holder that is alive and answering gives ENOENT too at times (measured on an ordinary Windows
      // PC with 64 probes at once, where 0.4.7 was seen to take a living holder's lock; reported from a sandbox from
      // the fifth probe on). On Windows nothing else in the ticket tells the two apart, so a pid that exists is never
      // called dead: nothing is signed, and a person follows "Lock recovery". What is given up: this case no longer
      // frees itself while the process that now has the pid lives. It does once that process ends.
      expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    } else {
      expect(await b.run({ op: "lock", wal, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: 6 });
    }

    // Without the per-OS evidence field the same ticket stays "unknown": not taken over.
    const wal2 = newWal("pidreuse-noevidence");
    await b.run({ op: "paths", wals: [wal2] });
    writeTicket(wal2, 5, { ...reuse, pipe: undefined, startTicks: undefined, lstart: undefined });
    expect(await b.run({ op: "lock", wal: wal2, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });

    if (IS_WIN) {
      // 0.4.8 (P0-3 A): the same holds for such a ticket one below a released top: a holder that died (g-5), was
      // passed over while its pid was gone (g-6, released since), and whose pid another process got afterwards.
      // Up to 0.4.7 g-5 read as "dead" (ENOENT); now it cannot be checked, so this call is refused as well.
      const wal3 = newWal("pidreuse-below-top");
      await b.run({ op: "paths", wals: [wal3] });
      const over = "f".repeat(32);
      writeTicket(wal3, 5, reuse);
      writeTicket(wal3, 6, { ...id, pid: await deadPid(), instanceId: over, pipe: `\\\\.\\pipe\\foundry-x402-${over}` });
      writeFileSync(join(lockDirOf(wal3), `g-6.${over}.rel`), "");
      expect(await b.run({ op: "lock", wal: wal3, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });

      // Both free themselves once the process that has the pid ends (the pid is gone).
      await new Promise<void>((res) => {
        sleeper.once("exit", () => res());
        sleeper.kill("SIGKILL");
      });
      expect(await b.run({ op: "lock", wal, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: 6 });
      expect(await b.run({ op: "lock", wal: wal3, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: 7 });
    }
  });

  // build-33 (relay 49, L2). "Is there a process with this pid?" can also be answered EPERM: there is one, and it is
  // not this user's (on Windows a process of another user, or of the system). That is "it exists", and the ticket is
  // then judged by what else it carries, like any ticket whose pid exists: (d) above, with that answer. Read as "could
  // not find out", the ticket would be waited for as busy without end on Windows, with no advice to clear it, and on
  // Linux and macOS it would never be recognised as another process's. (k6u) puts another error in the way (EIO),
  // which IS "could not find out".
  it("(d2) PID reuse, and asking about that pid answers EPERM (a process of another user): the ticket is judged as in (d)", async () => {
    const id = await realIdentity();
    const sleeper = spawn(process.execPath, ["-e", "setTimeout(()=>{},60000)"], { stdio: "ignore" });
    children.push(sleeper);
    const wal = newWal("pidreuse-eperm");
    const flag = join(dirname(wal), "kill-answer.flag");
    const b = await startChild({
      execArgv: ["--import", pathToFileURL(KILL_ANSWER).href],
      env: { P03_KILL_ANSWER_FLAG: flag, P03_KILL_ANSWER_PID: String(sleeper.pid), P03_KILL_ANSWER_CODE: "EPERM" },
    });
    await b.run({ op: "paths", wals: [wal] });
    const reuse: Record<string, unknown> = { ...id, pid: sleeper.pid, instanceId: "d".repeat(32) };
    if (IS_WIN) reuse.pipe = `\\\\.\\pipe\\foundry-x402-${"d".repeat(32)}`;
    if (process.platform === "linux") reuse.startTicks = "1";
    if (process.platform === "darwin") reuse.lstart = "Thu Jan 1 00:00:00 1970";
    writeTicket(wal, 5, reuse);
    writeFileSync(flag, "");
    if (IS_WIN) {
      expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    } else {
      expect(await b.run({ op: "lock", wal, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: 6 });
    }
  }, 30_000);

  // 0.4.8 (build-31c). A ticket below a released (or dead) top one is passed over only when its holder is KNOWN to be
  // gone: released, or dead. "Could not find out" (unknown) is not that. The holder below here is a real, living
  // process holding the lock; over its ticket lies a released one (as after someone passed over it by mistake and
  // then released in the ordinary way). If the lock skipped "unknown" tickets below the top as it skips dead ones, the waiter would take the
  // lock while that holder lives. The other tests of this file do not notice such a change: none of them has a
  // released top over an "unknown" ticket.
  // How the waiter comes to "unknown" is put in its way by a preload; what is tested is what the lock does with it.
  for (const [how, preload, env] of [
    ["asking whether its pid exists fails without an answer", KILL_ANSWER, null],
    ...(IS_WIN
      ? ([
          ["its pipe gives no answer (a holder that is busy or frozen)", PIPE_ANSWER, { P03_PIPE_ANSWER: "NOANSWER" }],
          ["its pipe fails with another error than ENOENT", PIPE_ANSWER, { P03_PIPE_ANSWER: "EACCES" }],
        ] as const)
      : []),
  ] as const) {
    it(`(k6u) a living holder below a released ticket, which the waiter cannot check (${how}), is not passed over`, async () => {
      const wal = newWal("k6-unknown");
      const flag = join(dirname(wal), "kill-answer.flag");
      const a = await startChild();
      const hold = startLock(a, { wal, waitRelease: true });
      const h = await hold.held();
      const b = await startChild({
        execArgv: ["--import", pathToFileURL(preload).href],
        env: env ?? { P03_KILL_ANSWER_FLAG: flag, P03_KILL_ANSWER_PID: String(a.pid) },
      });
      // Over A's ticket: the ticket of another instance, with its release marker (a real ticket of this machine
      // otherwise; its pid is gone).
      const over = "9".repeat(32);
      const top: Record<string, unknown> = { ...readTicket(wal, h.gen), pid: await deadPid(), instanceId: over };
      if (IS_WIN) top.pipe = `\\\\.\\pipe\\foundry-x402-${over}`;
      writeTicket(wal, h.gen + 1, top);
      writeFileSync(join(lockDirOf(wal), `g-${h.gen + 1}.${over}.rel`), "");
      writeFileSync(flag, "");

      const r = await b.run({ op: "lock", wal, diskWaitMs: 1500 });
      expect({ ok: r.ok, gen: r.gen ?? null, code: r.code }).toEqual({ ok: false, gen: null, code: "WAL_LOCK_BUSY" });
      expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`, `g-${h.gen + 1}`]);
      expect(() => process.kill(a.pid, 0)).not.toThrow(); // A lived all the while

      // Once A's process is gone (and the waiter can see that), its ticket is a dead holder's: the lock is free.
      await a.kill();
      rmSync(flag, { force: true });
      expect(await b.run({ op: "lock", wal, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: h.gen + 2 });
    }, 40_000);
  }

  // 0.4.8 (build-31c, after its review). More ways the look below a released top could be weakened with no other
  // test noticing, each on the side of passing over a holder that may live. A ticket below that cannot be judged (its
  // text is not a ticket; it cannot be read; it was written in another place, so its pid cannot be checked from
  // here) is not passed over: the lock is refused until a person clears it. And every ticket below the top is looked
  // at, not only the first: a living holder two tickets down is not passed over either.
  for (const [what, put] of [
    ["its text is not a ticket", (dir: string) => writeFileSync(join(dir, "g-2"), "{ half a ticket")],
    ["it cannot be read (a folder of that name)", (dir: string) => mkdirSync(join(dir, "g-2"))],
    [
      "it was written in another place",
      (dir: string, id: Record<string, unknown>) =>
        writeFileSync(join(dir, "g-2"), JSON.stringify({ ...id, gen: 2, pid: 1, instanceId: "7".repeat(32), platform: "a-platform-that-is-not-this-one" })),
    ],
  ] as const) {
    it(`(k6x) a ticket below a released one that cannot be judged (${what}) is not passed over: refused`, async () => {
      const id = await realIdentity();
      const wal = newWal("k6-unjudged");
      const b = await startChild();
      await b.run({ op: "paths", wals: [wal] });
      const over = "9".repeat(32);
      const top: Record<string, unknown> = { ...id, pid: await deadPid(), instanceId: over };
      if (IS_WIN) top.pipe = `\\\\.\\pipe\\foundry-x402-${over}`;
      writeTicket(wal, 3, top);
      writeFileSync(join(lockDirOf(wal), `g-3.${over}.rel`), "");
      put(lockDirOf(wal), id);

      const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
      expect({ ok: r.ok, gen: r.gen ?? null, code: r.code }).toEqual({ ok: false, gen: null, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
      expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual(["g-2", "g-3"]);

      // Without it (the person's step), the released top is passed over as usual.
      rmSync(join(lockDirOf(wal), "g-2"), { recursive: true, force: true });
      expect(await b.run({ op: "lock", wal, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: 4 });
    }, 40_000);
  }

  it("(k6y) a living holder is not passed over when it is not the first ticket below a released one (another released ticket lies between)", async () => {
    const wal = newWal("k6-second-below");
    const a = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const b = await startChild();
    const gone = await deadPid();
    // Over A's ticket: two tickets of other instances, each with its release marker.
    for (const [gen, inst] of [[h.gen + 1, "8".repeat(32)], [h.gen + 2, "9".repeat(32)]] as const) {
      const t: Record<string, unknown> = { ...readTicket(wal, h.gen), pid: gone, instanceId: inst };
      if (IS_WIN) t.pipe = `\\\\.\\pipe\\foundry-x402-${inst}`;
      writeTicket(wal, gen, t);
      writeFileSync(join(lockDirOf(wal), `g-${gen}.${inst}.rel`), "");
    }

    const r = await b.run({ op: "lock", wal, diskWaitMs: 1500 });
    expect({ ok: r.ok, gen: r.gen ?? null, code: r.code }).toEqual({ ok: false, gen: null, code: "WAL_LOCK_BUSY" });
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`, `g-${h.gen + 1}`, `g-${h.gen + 2}`]);
    expect(() => process.kill(a.pid, 0)).not.toThrow(); // A lived all the while

    // Once A's process is gone, its ticket is a dead holder's: the lock is free.
    await a.kill();
    expect(await b.run({ op: "lock", wal, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: h.gen + 3 });
  }, 40_000);

  // build-33 (relay 49, L4). The same when the top ticket is a dead holder's (no release marker; its pid is gone)
  // and not a released one: every ticket below it is looked at, not only the one right below. (k6y) has a released
  // top, and K6 (p02Fixes10) has the living holder right below a dead top: a lock that looked one ticket down below
  // a dead top passed both, and here it would take the lock while its holder lives.
  it("(k6z) a living holder is not passed over when the top ticket is a dead holder's and a released ticket lies between", async () => {
    const wal = newWal("k6-below-dead-top");
    const a = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const b = await startChild();
    const gone = await deadPid();
    const like = readTicket(wal, h.gen);
    // Over A's ticket: a released ticket of another instance, and over that the ticket of a holder that died holding.
    const released = "8".repeat(32);
    const died = "9".repeat(32);
    for (const [gen, inst] of [[h.gen + 1, released], [h.gen + 2, died]] as const) {
      const t: Record<string, unknown> = { ...like, pid: gone, instanceId: inst };
      if (IS_WIN) t.pipe = `\\\\.\\pipe\\foundry-x402-${inst}`;
      writeTicket(wal, gen, t);
    }
    writeFileSync(join(lockDirOf(wal), `g-${h.gen + 1}.${released}.rel`), "");

    const r = await b.run({ op: "lock", wal, diskWaitMs: 1500 });
    expect({ ok: r.ok, gen: r.gen ?? null, code: r.code }).toEqual({ ok: false, gen: null, code: "WAL_LOCK_BUSY" });
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`, `g-${h.gen + 1}`, `g-${h.gen + 2}`]);
    expect(() => process.kill(a.pid, 0)).not.toThrow(); // A lived all the while

    // Once A's process is gone, its ticket is a dead holder's: the lock is free.
    await a.kill();
    expect(await b.run({ op: "lock", wal, diskWaitMs: 5000 })).toMatchObject({ ok: true, gen: h.gen + 3 });
  }, 40_000);

  // build-33 (relay 49, L1). The tickets below the top are looked at from the youngest down, and the first that is
  // neither released nor dead is the answer. Here a living holder (g-2) has an older ticket below it that cannot be
  // judged from here (g-1, written in another place), and a released ticket above it. The answer is the living
  // holder ("busy: wait"), not the older ticket ("cannot be checked: a person clears the lock"): a person who
  // followed that would remove the lock of a holder that lives.
  it("(k6w) below a released top, a living holder over an older ticket that cannot be judged: refused as busy (the living holder is the answer)", async () => {
    const id = await realIdentity();
    const wal = newWal("k6-youngest-first");
    const a = await startChild();
    await a.run({ op: "paths", wals: [wal] });
    // g-1 is first the ticket of a holder that died (its pid is gone), so that A passes over it and holds g-2.
    const older = "7".repeat(32);
    const olderTicket: Record<string, unknown> = { ...id, pid: await deadPid(), instanceId: older };
    if (IS_WIN) olderTicket.pipe = `\\\\.\\pipe\\foundry-x402-${older}`;
    writeTicket(wal, 1, olderTicket);
    const hold = startLock(a, { wal, waitRelease: true, diskWaitMs: 5000 });
    expect((await hold.held()).gen).toBe(2);
    // Now g-1 reads as written in another place, and over A's ticket lies a released one.
    writeTicket(wal, 1, { ...olderTicket, platform: "a-platform-that-is-not-this-one" });
    const over = "9".repeat(32);
    const top: Record<string, unknown> = { ...readTicket(wal, 2), pid: await deadPid(), instanceId: over };
    if (IS_WIN) top.pipe = `\\\\.\\pipe\\foundry-x402-${over}`;
    writeTicket(wal, 3, top);
    writeFileSync(join(lockDirOf(wal), `g-3.${over}.rel`), "");

    const b = await startChild();
    const r = await b.run({ op: "lock", wal, diskWaitMs: 1500 });
    expect({ ok: r.ok, gen: r.gen ?? null, code: r.code }).toEqual({ ok: false, gen: null, code: "WAL_LOCK_BUSY" });
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual(["g-1", "g-2", "g-3"]);
    expect(() => process.kill(a.pid, 0)).not.toThrow(); // A lived all the while

    // Once A's process is gone, the ticket that cannot be judged is what is left below the top: now it is the answer.
    await a.kill();
    for (let i = 0; i < 250; i++) {
      try {
        process.kill(a.pid, 0);
      } catch {
        break;
      }
      await sleep(20);
    }
    await sleep(100);
    const after = await b.run({ op: "lock", wal, diskWaitMs: 1000 });
    expect({ ok: after.ok, code: after.code }).toEqual({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
  }, 40_000);

  it("(e2) a release marker written by another instance does not release the live holder's ticket", async () => {
    const wal = newWal("foreign-rel");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    writeFileSync(join(lockDirOf(wal), `g-${h.gen}.${"e".repeat(32)}.rel`), "");
    expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    a.release(hold.id);
    await hold.done;
  });

  it("(e4) deleting .lock.d while the holder is alive: the holder sees it lost the lock", async () => {
    const wal = newWal("deleted");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    await hold.held();
    rmSync(lockDirOf(wal), { recursive: true, force: true }); // procedure violation
    const r = await b.run({ op: "lock", wal, waitRelease: false, holdMs: 10, diskWaitMs: 1000 });
    expect(r).toMatchObject({ ok: true, gen: 1 });
    const c = await startChild();
    const cHold = startLock(c, { wal, waitRelease: true });
    await cHold.held();
    a.release(hold.id);
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: false });
    c.release(cHold.id);
    expect(await cHold.done).toMatchObject({ ok: true, stillHeld: true });
  });

  it("(e5) when the release marker cannot be written, others are refused, the owner sees RELEASE_STUCK, and a background retry recovers", async () => {
    const wal = newWal("stuck");
    const flag = join(dirname(wal), "fail-rel.flag");
    const a = await startChild({
      execArgv: ["--import", pathToFileURL(FAIL_REL).href],
      env: { P02_FAIL_REL_FLAG: flag },
    });
    const b = await startChild();
    writeFileSync(flag, ""); // from now on a's release markers cannot be written
    const r1 = await a.run({ op: "lock", wal });
    expect(r1.ok).toBe(true);
    expect(existsSync(join(lockDirOf(wal), `g-${r1.gen}.${a.instanceId}.rel`))).toBe(false);
    expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    expect(await a.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_RELEASE_STUCK" });
    // One from the failed release, one from the refused call.
    expect((await diagEvents(a, "wal_lock_release_stuck")).map((e) => e.exceptionType)).toEqual([
      "WalLockError:WAL_LOCK_RELEASE_STUCK",
      "WalLockError:WAL_LOCK_RELEASE_STUCK",
    ]);
    expect((await diagEvents(b, "wal_lock_refused")).map((e) => e.exceptionType)).toEqual(["WalLockError:WAL_LOCK_BUSY"]);
    rmSync(flag); // the cause goes away
    await sleep(2500);
    expect(existsSync(join(lockDirOf(wal), `g-${r1.gen}.${a.instanceId}.rel`))).toBe(true);
    expect((await b.run({ op: "lock", wal, diskWaitMs: 600 })).ok).toBe(true);
  }, 30_000);

  // 05zzp P12, on any OS through a process that says it is Linux (test/walLock/fake-linux-preload.mjs; the real
  // Linux test is p02Design8 (c3)). The ticket's holder is alive (this test process) but its start ticks differ from
  // what this "kernel" says: judged, it reads as dead and is passed over. Only a ticket of the same time namespace is
  // judged; another, or an unknown one, is unverifiable (never passed over).
  it.each([
    ["another time namespace", "time:[4026531834]", "time:[4026532999]", "unverifiable"],
    ["the same time namespace (judged)", "time:[4026531834]", "time:[4026531834]", "judged"],
    ["a ticket written before timeNs, in a kernel with time namespaces", "time:[4026531834]", undefined, "unverifiable"],
    ["a ticket written before timeNs, in a kernel without them (ENOENT: none)", "ENOENT", undefined, "judged"],
    ["this process's time namespace could not be read (EACCES)", "EACCES", "time:[4026531834]", "unverifiable"],
  ] as const)("(P12, 05zzp) a Linux ticket of %s", async (_n, mine, ticketNs, expected) => {
    const wal = newWal("timens");
    const b = await startChild({
      execArgv: ["--import", pathToFileURL(FAKE_LINUX).href],
      env: { P02_FAKE_TIMENS: mine, P02_FAKE_OTHER_TICKS: "999" },
    });
    await b.run({ op: "paths", wals: [wal] });
    writeTicket(wal, 7, {
      v: 1,
      instanceId: "a".repeat(32),
      pid: process.pid, // alive
      platform: "linux",
      acquiredAtMs: Date.now(),
      kernelId: "11111111-2222-3333-4444-555555555555",
      pidNs: "pid:[4026531836]",
      startTicks: "555", // not what this "kernel" says for that pid: judged, the holder reads as dead
      ...(ticketNs === undefined ? {} : { timeNs: ticketNs }),
    });
    const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
    if (expected === "unverifiable") {
      expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
      expect(ticketNames(wal)).toEqual(["g-7"]);
    } else {
      expect(r).toMatchObject({ ok: true, gen: 8 });
    }
  });

  it("(P13-1, 05zzp) the wall clock is set back 10 minutes while a call waits for the lock: the wait still ends after diskWaitMs", async () => {
    const wal = newWal("clock-back");
    const flag = join(dirname(wal), "clock-back.flag");
    const a = await startChild();
    const b = await startChild({ execArgv: ["--import", pathToFileURL(CLOCK_BACK).href], env: { P02_CLOCK_BACK_FLAG: flag } });
    const hold = startLock(a, { wal, waitRelease: true });
    await hold.held();
    writeFileSync(flag, "");
    const t0 = performance.now();
    const r = await b.run({ op: "lock", wal, diskWaitMs: 800 });
    const waited = performance.now() - t0;
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    expect(waited).toBeGreaterThanOrEqual(700);
    expect(waited).toBeLessThan(8000); // before 05zzp P13-1: 10 minutes more (the deadline was on the wall clock)
    a.release(hold.id);
    await hold.done;
  }, 30_000);

  it("(P8, 05zzp) our ticket does not read back once and its release marker fails once: it is released all the same, the lock is not kept from everyone", async () => {
    const wal = newWal("flaky-readback");
    // The lock folder as the lock names it (next to the WAL's real path; macOS's /var is /private/var).
    const lockDir = join(realpathSync.native(dirname(wal)), "wal.jsonl.lock.d");
    const a = await startChild({ execArgv: ["--import", pathToFileURL(FLAKY_READBACK).href], env: { P02_FLAKY_DIR: lockDir } });
    const b = await startChild();
    const ra = await a.run({ op: "lock", wal, diskWaitMs: 2000 });
    // g-1 did not read back as a's, and its marker failed once: before 05zzp P8 nothing tried again, so g-1 stayed a
    // live ticket of a (a and everyone else refused for as long as a lives).
    expect(existsSync(join(lockDirOf(wal), `g-1.${a.instanceId}.rel`))).toBe(true);
    expect(ra).toMatchObject({ ok: true });
    expect(ra.gen).toBeGreaterThan(1);
    expect(await b.run({ op: "lock", wal, diskWaitMs: 2000 })).toMatchObject({ ok: true });
  }, 30_000);

  it("(e6) without hard links the lock falls back to O_EXCL tickets and still excludes other processes", async () => {
    const wal = newWal("nolink");
    const a = await startChild({ execArgv: ["--import", pathToFileURL(NO_LINK).href] });
    const b = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    expect(readTicket(wal, h.gen).instanceId).toBe(a.instanceId);
    expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    a.release(hold.id);
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    expect((await b.run({ op: "lock", wal, diskWaitMs: 600 })).ok).toBe(true);
  });

  it("(e7) leftover temp files do not confuse generations; only old ones are cleaned by the holder", async () => {
    const wal = newWal("tmp");
    const b = await startChild();
    await b.run({ op: "paths", wals: [wal] });
    const old = join(lockDirOf(wal), `t-${"f".repeat(32)}-0000aaaa`);
    const young = join(lockDirOf(wal), `t-${"f".repeat(32)}-0000bbbb`);
    writeFileSync(old, "{}");
    writeFileSync(young, "{}");
    const past = new Date(Date.now() - 120_000);
    utimesSync(old, past, past);
    expect(await b.run({ op: "lock", wal, diskWaitMs: 300 })).toMatchObject({ ok: true, gen: 1 });
    expect(existsSync(old)).toBe(false);
    expect(existsSync(young)).toBe(true);
  });

  it("(e8) without hard links, a ticket whose body could not be written is not taken: the caller never enters", async () => {
    const wal = newWal("emptyticket");
    const a = await startChild({ execArgv: ["--import", pathToFileURL(EMPTY_TICKET).href], warm: false });
    const r = await a.run({ op: "lock", wal, diskWaitMs: 600 });
    expect(r.ok).toBe(false); // ok:true would mean the function ran under a ticket nobody can read
    expect(["WAL_LOCK_BUSY", "WAL_LOCK_HOLDER_UNVERIFIABLE"]).toContain(r.code);
    expect(readFileSync(join(lockDirOf(wal), "g-1"), "utf8")).toBe("");
    expect(existsSync(join(lockDirOf(wal), `g-1.${a.instanceId}.rel`))).toBe(true);
    expect(await diagEvents(a, "wal_lock_ticket_unreadable")).toHaveLength(1);
    // The empty ticket stays until a person clears it (README recovery steps), for every process.
    expect(await a.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({
      ok: false,
      code: "WAL_LOCK_HOLDER_UNVERIFIABLE",
    });
  });

  it("(e3) a stale view: a ticket placed at an already-cleaned low number is not held", async () => {
    const wal = newWal("stale-low");
    const a = await startChild();
    const s = await startStaleChild(wal, "link");
    expect((await a.run({ op: "lock", wal })).gen).toBe(1);
    s.armPause();
    const bLock = startLock(s.c, { wal, diskWaitMs: 4000 });
    expect(await s.pausedView()).toContain("g-1"); // B saw g-1 released and stopped just before linking g-2
    for (let i = 0; i < 3; i++) await a.run({ op: "lock", wal }); // g-2..g-4; cleaning at g-4 removes g-1, g-2
    const hold = startLock(a, { wal, waitRelease: true });
    expect((await hold.held()).gen).toBe(5);
    expect(existsSync(join(lockDirOf(wal), "g-2"))).toBe(false);
    s.resume();
    const r = await bLock.done;
    expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" }); // A holds g-5; B did not enter with g-2
    expect(readTicket(wal, 2).instanceId).toBe(s.c.instanceId); // B really placed g-2 ...
    expect(existsSync(join(lockDirOf(wal), `g-2.${s.c.instanceId}.rel`))).toBe(true); // ... and released it at once
    a.release(hold.id);
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
  }, 30_000);

  it("(e3, Fable 1-3, 05r J4) a view read before a person deleted .lock.d: the late ticket is taken back, the new chain's holder keeps the lock, never two holders", async () => {
    const wal = newWal("stale-deleted");
    const a = await startChild();
    const c = await startChild();
    const s = await startStaleChild(wal, "tmpwrite");
    for (let i = 0; i < 3; i++) await a.run({ op: "lock", wal }); // g-3 released (g-2, g-3 remain)
    s.armPause();
    const bLock = startLock(s.c, { wal, diskWaitMs: 15_000, holdMs: 10 });
    expect(await s.pausedView()).toContain("g-3"); // B decided to place g-4 on the basis of g-3, then stopped
    rmSync(lockDirOf(wal), { recursive: true, force: true }); // a person deletes the lock folder
    const cHold = startLock(c, { wal, waitRelease: true });
    expect((await cHold.held()).gen).toBe(1); // C starts a new chain and holds g-1
    s.resume();
    // B's late g-4 was placed over a g-3 that is gone (C's g-1 of the new chain is below it). Before 05r J4, B
    // released g-4 and took g-5 over it while C still held g-1 (C only learned afterwards: 05q 4). Now B takes
    // g-4 back and judges C's g-1 like any ticket: alive, so B waits.
    const early = await Promise.race([bLock.done.then(() => "B finished"), sleep(2000).then(() => "B waiting")]);
    expect(early).toBe("B waiting");
    expect(existsSync(join(lockDirOf(wal), "g-4"))).toBe(false);
    expect(existsSync(join(lockDirOf(wal), `g-4.${s.c.instanceId}.rel`))).toBe(false);
    c.release(cHold.id);
    expect(await cHold.done).toMatchObject({ ok: true, stillHeld: true }); // C never lost it
    expect(await bLock.done).toMatchObject({ ok: true, gen: 2, stillHeld: true }); // then B, in order
  }, 30_000);

  it("(k1) every refusal leaves exactly one diagnostic in the refusing process, with its code", async () => {
    const wal = newWal("diag");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    await hold.held();
    expect(await b.run({ op: "lock", wal, diskWaitMs: 300 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    let refused = await diagEvents(b, "wal_lock_refused");
    expect(refused).toHaveLength(1);
    expect(refused[0]!.exceptionType).toBe("WalLockError:WAL_LOCK_BUSY");
    a.release(hold.id);
    await hold.done;

    const wal2 = newWal("diag-unverifiable");
    await b.run({ op: "paths", wals: [wal2] });
    writeTicket(wal2, 1, "{not json");
    expect(await b.run({ op: "lock", wal: wal2, diskWaitMs: 300 })).toMatchObject({
      ok: false,
      code: "WAL_LOCK_HOLDER_UNVERIFIABLE",
    });
    refused = await diagEvents(b, "wal_lock_refused");
    expect(refused.map((e) => e.exceptionType)).toEqual([
      "WalLockError:WAL_LOCK_BUSY",
      "WalLockError:WAL_LOCK_HOLDER_UNVERIFIABLE",
    ]);
    expect(await diagEvents(a, "wal_lock_refused")).toHaveLength(0);
  });

  it("(j) different spellings of one WAL share one lock inside a process (no disk wait between them)", async () => {
    const wal = newWal("spellings");
    const b = await startChild();
    const spellings = [wal, IS_WIN || process.platform === "darwin" ? wal.toUpperCase() : wal, join(dirname(wal), ".", "wal.jsonl")];
    const p = await b.run({ op: "paths", wals: spellings });
    expect(new Set(p.paths.map((x: any) => x.key)).size).toBe(1);
    expect(new Set(p.paths.map((x: any) => x.lockDir)).size).toBe(1);
    const r = await b.run({
      op: "parallel",
      calls: spellings.map((w) => ({ wal: w, holdMs: 300, diskWaitMs: 100 })),
    });
    expect(r.results.every((x: any) => x.ok)).toBe(true);
    const iv = r.results.map((x: any) => [x.startAt, x.endAt]).sort((x: any, y: any) => x[0] - y[0]);
    for (let i = 1; i < iv.length; i++) expect(iv[i][0]).toBeGreaterThanOrEqual(iv[i - 1][1]);
  });

  it("(j) a symlink to the WAL file uses the same lock as the real path", async (ctx) => {
    const wal = newWal("symlink");
    writeFileSync(wal, "");
    const link = join(dirname(wal), "link.jsonl");
    try {
      symlinkSync(wal, link, "file");
    } catch {
      ctx.skip(); // Windows without the symlink privilege
      return;
    }
    const b = await startChild();
    const p = await b.run({ op: "paths", wals: [wal, link] });
    expect(p.paths[0].key).toBe(p.paths[1].key);
    expect(p.paths[1].realWalPath).toBe(p.paths[0].realWalPath);
  });

  it("(j2) two copies of the module in one process do not take over each other", async () => {
    const wal = newWal("copies");
    const b = await startChild();
    const r = await b.run({ op: "secondCopy", wal, holdMs: 1500, diskWaitMs: 600 });
    expect(r.ids[0]).not.toBe(r.ids[1]);
    expect(r.first).toMatchObject({ ok: true, stillHeld: true });
    expect(r.other).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
  });

  it("(j3) a worker terminated while holding: never a double holder; free at the latest when its process ends", async () => {
    const wal = newWal("worker");
    const a = await startChild();
    const b = await startChild();
    expect((await a.run({ op: "workerHoldTerminate", wal })).ok).toBe(true);
    const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
    if (IS_WIN) {
      // 0.4.8 (P0-3 A), changed on purpose. The worker owned its liveness pipe and terminate() closed it, so the
      // probe answers ENOENT. Up to 0.4.7 that alone meant "dead" and the lock was taken here (r.ok was true). The
      // pid in the ticket is the worker's process, and it is alive: a pid that exists is never called dead on
      // Windows any more (a living holder's pipe answers ENOENT too at times), so this waits for the process to end,
      // as on Linux and macOS.
      expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
    } else {
      // Linux/macOS: same pid and start time as the live process, so it is "alive" until the process ends.
      expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    }
    await a.kill();
    expect((await b.run({ op: "lock", wal, diskWaitMs: 5000 })).ok).toBe(true);
  }, 30_000);

  it.runIf(IS_WIN)("(j5) Windows: the ticket names a pipe that is listening while the holder lives", async () => {
    const wal = newWal("pipe");
    const a = await startChild();
    const hold = startLock(a, { wal, waitRelease: true });
    const h = await hold.held();
    const t = readTicket(wal, h.gen);
    expect(typeof t.pipe).toBe("string");
    expect((await a.run({ op: "hasPipe" })).hasPipe).toBe(true);
    const connected = await new Promise<boolean>((res) => {
      const s = connect(t.pipe);
      s.on("connect", () => {
        s.destroy();
        res(true);
      });
      s.on("error", () => res(false));
    });
    expect(connected).toBe(true);
    a.release(hold.id);
    await hold.done;
  });

  // 0.4.8 (P0-3 A, build-30b), changed on purpose. Up to 0.4.7 this test was named "... is never seen as gone (no
  // ENOENT)" and failed when one of the raw answers below was ENOENT. On an ordinary Windows PC a busy pipe gives no
  // answer (ERROR_PIPE_BUSY: the connect waits), but in a restricted sandbox the fifth connect on answers ENOENT, and
  // the lock code says so itself since build-30 (walLock.ts, judgeHolder). What the lock promises is the same in both
  // places, and it is what this test holds now: a frozen, living holder is not taken over. The raw answers are still
  // printed; of them only what both places share is checked. Which code the waiter gets depends on the place
  // (no answer: WAL_LOCK_BUSY; ENOENT on every probe: WAL_LOCK_HOLDER_UNVERIFIABLE), so both are allowed here, and
  // the two tests after this one put each answer in the way and name its code.
  it.runIf(IS_WIN)("(j6) Windows: a frozen holder whose pipe instances are all busy is not taken over, whatever the busy pipe answers (nothing, or ENOENT)", async () => {
    const wal = newWal("pipebusy");
    const a = await startChild();
    const b = await startChild();
    const hold = startLock(a, { wal, freezeMs: 7000 });
    const h = await hold.held();
    const heldSeenAt = Date.now();
    const t = readTicket(wal, h.gen);
    const socks: ReturnType<typeof connect>[] = [];
    const probe = () =>
      new Promise<string>((res) => {
        const sock = connect(t.pipe);
        socks.push(sock);
        const timer = setTimeout(() => res("timeout"), 1200);
        sock.on("connect", () => {
          clearTimeout(timer);
          res("connected"); // kept open: it occupies one pipe instance of the frozen holder
        });
        sock.on("error", (e: any) => {
          clearTimeout(timer);
          res(String(e?.code ?? e));
        });
      });
    const outcomes: string[] = [];
    for (let i = 0; i < 6; i++) outcomes.push(await probe());
    console.log(`[j6] holder frozen since ${heldSeenAt - h.startAt} ms after start; pipe outcomes: ${JSON.stringify(outcomes)}`);
    for (const o of outcomes) expect(["connected", "timeout", "ENOENT"]).toContain(o);
    // The pipe did get busy: "timeout" on an ordinary PC (the connect waits), "ENOENT" in a restricted sandbox.
    expect(outcomes.some((o) => o !== "connected")).toBe(true);
    // B's own probe now meets the busy pipe as well: it must refuse, not take over.
    const r = await b.run({ op: "lock", wal, diskWaitMs: 2000 });
    expect({ ok: r.ok, gen: r.gen ?? null }).toEqual({ ok: false, gen: null });
    expect(["WAL_LOCK_BUSY", "WAL_LOCK_HOLDER_UNVERIFIABLE"]).toContain(r.code);
    expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`]);
    for (const sock of socks) sock.destroy();
    expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
  }, 40_000);

  // The two places of (j6), each with its answer put in the way of the waiter's probes (the test's preload), so that
  // both run on every Windows machine: an ordinary PC never shows the sandbox's answer, and a sandbox never the other.
  for (const [place, answer, code] of [
    ["an ordinary PC (no answer from the busy pipe)", "NOANSWER", "WAL_LOCK_BUSY"],
    ["a restricted sandbox (ENOENT from the busy pipe)", "ENOENT", "WAL_LOCK_HOLDER_UNVERIFIABLE"],
  ] as const) {
    it.runIf(IS_WIN)(`(j6) Windows, as in ${place}: the frozen holder is not taken over, and the waiter gets ${code}`, async () => {
      const wal = newWal("pipebusy-place");
      const log = join(dirname(wal), "probes.jsonl");
      const a = await startChild();
      const b = await startChild({
        execArgv: ["--import", pathToFileURL(PIPE_ANSWER).href],
        env: { P03_PIPE_ANSWER: answer, P03_PIPE_LOG: log },
      });
      // The holder stays frozen for 6 s and the waiter waits 1.5 s (about 2.5 s with "no answer": a probe is given
      // up after 1 s), so the waiter has answered long before the holder wakes and releases, also on a busy PC.
      const hold = startLock(a, { wal, freezeMs: 6000 });
      const h = await hold.held();
      const t = readTicket(wal, h.gen);
      const r = await b.run({ op: "lock", wal, diskWaitMs: 1500 });
      expect({ ok: r.ok, gen: r.gen ?? null }).toEqual({ ok: false, gen: null });
      expect(r.code).toBe(code);
      // every probe of the holder's pipe was given this place's answer
      const given = readFileSync(log, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l))
        .filter((p) => p.pipe === t.pipe)
        .map((p) => p.answer);
      expect(given.length).toBeGreaterThan(0);
      expect([...new Set(given)]).toEqual([answer]);
      expect(ticketNames(wal).filter((n) => /^g-\d+$/.test(n))).toEqual([`g-${h.gen}`]);
      expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    }, 30_000);
  }

  it.runIf(process.platform === "linux")("(a, Linux) a zombie holder (killed, not reaped) is detected as dead", async () => {
    const wal = newWal("zombie");
    const heldFile = join(dirname(wal), "held.json");
    // `exec sleep` replaces the shell, so the background node child is never reaped when it dies.
    const sh = spawn("/bin/sh", ["-c", `"${process.execPath}" "${HOLD_FOREVER}" "${BUILD}" "${wal}" "${heldFile}" & exec sleep 60`], {
      stdio: "ignore",
    });
    children.push(sh);
    for (let i = 0; i < 100 && !existsSync(heldFile); i++) await sleep(50);
    const { pid } = JSON.parse(readFileSync(heldFile, "utf8"));
    process.kill(pid, "SIGKILL");
    await sleep(200);
    expect(readFileSync(`/proc/${pid}/stat`, "utf8")).toMatch(/\) Z /);
    const b = await startChild();
    expect((await b.run({ op: "lock", wal, diskWaitMs: 3000 })).ok).toBe(true);
  });

  it.runIf(process.platform === "darwin")("(d2, macOS) a holder started with another locale is not mistaken for dead", async () => {
    const wal = newWal("locale");
    const a = await startChild({ env: { LANG: "ja_JP.UTF-8", LC_ALL: "ja_JP.UTF-8" } });
    const b = await startChild({ env: { LANG: "C", LC_ALL: "C" } });
    const hold = startLock(a, { wal, waitRelease: true });
    await hold.held();
    expect(await b.run({ op: "lock", wal, diskWaitMs: 2500 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
    a.release(hold.id);
    await hold.done;
  });
});
