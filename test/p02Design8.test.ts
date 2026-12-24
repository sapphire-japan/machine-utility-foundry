/**
 * P0-2: the tests of 03-design.md section 8 that 05x (section 4, item 4) found missing, and the 05z K9 behaviour.
 *  (c2)  Linux: a ticket of this kernel but another pid namespace is unverifiable (walLock.ts samePlace)
 *  (j5)  Windows: the liveness pipe is named in a ticket only once it listens; an 'error' after that never closes it
 *  (a)   macOS: a zombie holder (exited, not reaped) is dead
 *  (c)   Linux/macOS: own identity complete, but the other holder's /proc/<pid>/stat or `ps` fails -> "unknown"
 *  (h)   foundry_wallet_status: an orphan pause gives walError ...WAL_ORPHAN_PAUSE; a damaged WAL another walError
 *  (k9)  a pipe name other than the instance's own is never connected to; an unwritable lock folder fails at once;
 *        REENTRANT and LOST leave diagnostics
 * Lock tests run real child processes (test/walLock/child.mjs) on a build of the package, as test/walLock.test.ts does.
 * No network: every RPC answer is a function in this file.
 */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { connect, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  FoundryLocalMcpBridge,
  WalLockError,
  clearSdkDiagnostics,
  getRecentSdkDiagnostics,
} from "../packages/x402-safe-fetch/src/index.js";
import { withWalLock } from "../packages/x402-safe-fetch/src/walLock.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const PKG = join(REPO, "packages", "x402-safe-fetch");
const CHILD = join(HERE, "walLock", "child.mjs");
const HOLD_FOREVER = join(HERE, "walLock", "hold-forever.mjs");
const PIPE_PRELOAD = join(HERE, "p02Design8", "pipe-preload.mjs");
const JUDGE_FAIL = join(HERE, "p02Design8", "judge-fail-preload.mjs");
const IS_WIN = process.platform === "win32";
const IS_LINUX = process.platform === "linux";
const IS_MAC = process.platform === "darwin";
const IS_ROOT = typeof process.getuid === "function" && process.getuid() === 0;
const THROWAWAY_KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const RPC = "https://rpc.example.test";

let BUILD = "";
let WORK = "";
const children: ChildProcess[] = [];
const servers: Server[] = [];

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
            });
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

/** A child that has read its own identity once (a lock on a private WAL), unless `warm: false`. */
async function startChild(opts: { env?: Record<string, string>; execArgv?: string[]; warm?: boolean } = {}) {
  const c = await spawnChild(opts);
  if (opts.warm !== false) {
    const r = await c.run({ op: "lock", wal: newWal("warm"), diskWaitMs: 0 });
    if (!r.ok) throw new Error(`warm-up lock failed: ${JSON.stringify(r)}`);
  }
  return c;
}

function startLock(c: Child, op: Record<string, unknown>) {
  const id = `op${seq + 1}`;
  const done = c.run({ op: "lock", ...op });
  return { id, done, held: () => c.held(id) };
}

function newWal(name: string) {
  return join(mkdtempSync(join(WORK, `${name}-`)), "wal.jsonl");
}
const lockDirOf = (wal: string) => `${wal}.lock.d`;
const ticketNames = (wal: string) => readdirSync(lockDirOf(wal)).sort();
const readTicket = (wal: string, gen: number) => JSON.parse(readFileSync(join(lockDirOf(wal), `g-${gen}`), "utf8"));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const preload = (file: string) => ["--import", pathToFileURL(file).href];

function writeTicket(wal: string, gen: number, ticket: Record<string, unknown>) {
  mkdirSync(lockDirOf(wal), { recursive: true });
  writeFileSync(join(lockDirOf(wal), `g-${gen}`), JSON.stringify({ ...ticket, gen }));
}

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

async function diagEvents(c: Child, event: string): Promise<{ event: string; exceptionType: string }[]> {
  const d = await c.run({ op: "diag" });
  return d.events.filter((e: any) => e.event === event);
}

function connectsTo(pipe: string): Promise<boolean | string> {
  return new Promise((res) => {
    const s = connect(pipe);
    const timer = setTimeout(() => {
      s.destroy();
      res("timeout");
    }, 2000);
    s.on("connect", () => {
      clearTimeout(timer);
      s.destroy();
      res(true);
    });
    s.on("error", (e: any) => {
      clearTimeout(timer);
      res(String(e?.code ?? e));
    });
  });
}

const readLog = (file: string) =>
  existsSync(file)
    ? readFileSync(file, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { step: string; atMs: number; name: string })
    : [];

beforeAll(() => {
  WORK = mkdtempSync(join(tmpdir(), "p02-design8-"));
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
  for (const s of servers.splice(0)) s.close();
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

describe("P0-2 03-design 8 (missing per 05x 4-4) and 05z K9", { timeout: 30_000 }, () => {
  // ------------------------------------------------------------------------------------------- (c2) pidNs
  it.runIf(IS_LINUX)(
    "(c3, Linux, 05zzp P12) a ticket of this kernel and pid namespace but another time namespace is unverifiable: never passed over, even with a dead pid",
    async () => {
      const id = await realIdentity();
      expect(typeof id.timeNs).toBe("string"); // a time namespace, or "none" where the kernel has none
      const pid = await deadPid();
      const b = await startChild();
      const wal = newWal("other-timens");
      await b.run({ op: "paths", wals: [wal] });
      writeTicket(wal, 7, { ...id, pid, timeNs: "time:[4026531999]", instanceId: "a".repeat(32) });
      expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
      expect(ticketNames(wal)).toEqual(["g-7"]);

      // Sanity: the same ticket with THIS time namespace is judged (dead pid) and taken.
      const wal2 = newWal("same-timens");
      await b.run({ op: "paths", wals: [wal2] });
      writeTicket(wal2, 7, { ...id, pid, instanceId: "a".repeat(32) });
      expect(await b.run({ op: "lock", wal: wal2, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: 8 });
    },
  );

  it.runIf(IS_LINUX)(
    "(c2, Linux) a ticket of this kernel but another pid namespace is unverifiable: never passed over, even with a dead pid",
    async () => {
      const id = await realIdentity();
      expect(typeof id.kernelId).toBe("string");
      expect(typeof id.pidNs).toBe("string");
      const pid = await deadPid(); // in THIS namespace the pid is gone: only samePlace's pidNs check holds it back
      const b = await startChild();
      const wal = newWal("other-pidns");
      await b.run({ op: "paths", wals: [wal] });
      writeTicket(wal, 7, { ...id, pid, pidNs: "pid:[4026531999]", instanceId: "a".repeat(32) });
      const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
      expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
      expect(ticketNames(wal)).toEqual(["g-7"]);

      // Sanity: the same ticket with THIS namespace is judged (dead pid) and taken.
      const wal2 = newWal("same-pidns");
      await b.run({ op: "paths", wals: [wal2] });
      writeTicket(wal2, 7, { ...id, pid, instanceId: "a".repeat(32) });
      expect(await b.run({ op: "lock", wal: wal2, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: 8 });
    },
  );

  // ------------------------------------------------------------------------------------------- (j5) pipe
  it.runIf(IS_WIN)(
    "(j5) Windows: a slow-starting liveness pipe is written into a ticket only after it listens",
    async () => {
      const log = join(mkdtempSync(join(WORK, "pipelog-")), "pipe.log");
      // warm: false, so the first identity (and the pipe) is made inside this lock call.
      const a = await startChild({
        execArgv: preload(PIPE_PRELOAD),
        env: { P02D8_LISTEN_DELAY_MS: "1500", P02D8_PIPE_LOG: log },
        warm: false,
      });
      const wal = newWal("pipe-slow");
      const hold = startLock(a, { wal, waitRelease: true, diskWaitMs: 0 });
      const h = await hold.held();
      const t = readTicket(wal, h.gen);
      expect(await connectsTo(t.pipe)).toBe(true); // at once: the pipe named in the ticket answers
      const steps = readLog(log);
      const called = steps.find((s) => s.step === "listen-called");
      const listening = steps.find((s) => s.step === "listening");
      expect(called?.name).toBe(t.pipe);
      expect(listening?.name).toBe(t.pipe);
      expect(listening!.atMs - called!.atMs).toBeGreaterThanOrEqual(1400); // the delay really happened
      expect(t.acquiredAtMs).toBeGreaterThanOrEqual(listening!.atMs); // the ticket was built after listening
      a.release(hold.id);
      expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    },
  );

  it.runIf(IS_WIN)(
    "(j5) Windows: an 'error' on the listening pipe server does not close it; the live holder is not passed over",
    async () => {
      const log = join(mkdtempSync(join(WORK, "pipelog-")), "pipe.log");
      const a = await startChild({
        execArgv: preload(PIPE_PRELOAD),
        env: { P02D8_ERROR_AFTER_MS: "200", P02D8_PIPE_LOG: log },
      });
      const b = await startChild();
      for (let i = 0; i < 100 && !readLog(log).some((s) => s.step === "error-emitted"); i++) await sleep(50);
      expect(readLog(log).some((s) => s.step === "error-emitted")).toBe(true);
      expect((await diagEvents(a, "wal_lock_pipe_error")).map((e) => e.exceptionType)).toEqual(["Error:EPIPE"]);
      expect((await a.run({ op: "hasPipe" })).hasPipe).toBe(true);

      const wal = newWal("pipe-error");
      const hold = startLock(a, { wal, waitRelease: true });
      const h = await hold.held();
      const t = readTicket(wal, h.gen);
      expect(t.pipe).toBe(readLog(log).find((s) => s.step === "error-emitted")!.name);
      expect(await connectsTo(t.pipe)).toBe(true);
      expect(await b.run({ op: "lock", wal, diskWaitMs: 1500 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
      a.release(hold.id);
      expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
    },
  );

  // ------------------------------------------------------------------------------------------- (a) macOS zombie
  it.runIf(IS_MAC)("(a, macOS) a zombie holder (killed, not reaped) is detected as dead", async () => {
    const wal = newWal("zombie");
    const heldFile = join(dirname(wal), "held.json");
    // `exec sleep` replaces the shell, so the background node child is never reaped when it dies.
    const sh = spawn("/bin/sh", ["-c", `"${process.execPath}" "${HOLD_FOREVER}" "${BUILD}" "${wal}" "${heldFile}" & exec sleep 60`], {
      stdio: "ignore",
    });
    children.push(sh);
    for (let i = 0; i < 200 && !existsSync(heldFile); i++) await sleep(50);
    const { pid, gen } = JSON.parse(readFileSync(heldFile, "utf8"));
    process.kill(pid, "SIGKILL");
    let stat = "";
    for (let i = 0; i < 40; i++) {
      await sleep(50);
      stat = execFileSync("/bin/ps", ["-o", "stat=", "-p", String(pid)], { encoding: "utf8" }).trim();
      if (stat.startsWith("Z")) break;
    }
    expect(stat.startsWith("Z")).toBe(true); // still in the process table: kill(pid, 0) succeeds
    const b = await startChild();
    expect(await b.run({ op: "lock", wal, diskWaitMs: 3000 })).toMatchObject({ ok: true, gen: gen + 1 });
  });

  // ------------------------------------------------------------------------------------------- (c) judge fails
  for (const mode of IS_LINUX ? ["throw", "garbage"] : IS_MAC ? ["empty", "exit1"] : ["(none on this OS)"]) {
    it.runIf(IS_LINUX || IS_MAC)(
      `(c) own identity complete, but reading the other holder fails (${mode}): "unknown", the live holder is never passed over`,
      async () => {
        const wal = newWal(`judgefail-${mode}`);
        const failLog = join(dirname(wal), "fail.log");
        const a = await startChild();
        const hold = startLock(a, { wal, waitRelease: true });
        const h = await hold.held();
        const b = await startChild({
          execArgv: preload(JUDGE_FAIL),
          env: { P02D8_TARGET_PID: String(a.pid), P02D8_FAIL_MODE: mode, P02D8_FAIL_LOG: failLog },
        });
        // B's own identity was read in full (its warm-up lock went through it).
        expect(await diagEvents(b, "wal_lock_identity_incomplete")).toHaveLength(0);
        const r = await b.run({ op: "lock", wal, diskWaitMs: 1500 });
        expect(r).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
        expect(r.ms).toBeGreaterThanOrEqual(1500);
        expect(readFileSync(failLog, "utf8")).toContain(String(a.pid)); // the faked read was really asked for
        expect(ticketNames(wal)).toEqual([`g-${h.gen}`]); // nothing placed over the holder
        a.release(hold.id);
        expect(await hold.done).toMatchObject({ ok: true, stillHeld: true });
      },
    );
  }

  // ------------------------------------------------------------------------------------------- (h) walError
  it("(h) foundry_wallet_status: an orphan pause gives walError with WAL_ORPHAN_PAUSE; a damaged WAL gives another walError", async () => {
    const status = async (wal: string) => {
      const bridge = new FoundryLocalMcpBridge({
        privateKeyHex: THROWAWAY_KEY,
        foundryOrigin: "https://foundry.example.test",
        walFilePath: wal,
        rpcUrls: [RPC],
        dnsLookup: async () => ["93.184.216.34"],
        rawFetch: async () => Response.json({ jsonrpc: "2.0", id: 1, result: `0x${"0".repeat(64)}` }),
      });
      const resp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "foundry_wallet_status", arguments: {} },
      })) as { result: { structuredContent: { walError?: string; unresolvedOutcomeUnknownCount?: number } } };
      return resp.result.structuredContent;
    };

    // An orphan patch without ref: live for 11 minutes after its updatedAtUtc.
    const orphanWal = join(mkdtempSync(join(WORK, "h-orphan-")), "wal.jsonl");
    writeFileSync(
      orphanWal,
      `${JSON.stringify({ op: "patch", attemptId: "ghost", patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: new Date().toISOString() } })}\n`,
    );
    const paused = await status(orphanWal);
    expect(paused.walError).toBe("wal_status_reconcile_failed:WalLockError:WAL_ORPHAN_PAUSE");
    expect(paused.unresolvedOutcomeUnknownCount).toBeUndefined();

    // A damaged WAL (a broken line that is not the tail): a walError, but not the orphan pause.
    const damagedWal = join(mkdtempSync(join(WORK, "h-damaged-")), "wal.jsonl");
    writeFileSync(damagedWal, `{not json\n{"op":"insert"}\n`);
    const damaged = await status(damagedWal);
    expect(damaged.walError).toMatch(/^wal_status_reconcile_failed:/);
    expect(damaged.walError).not.toContain("WAL_ORPHAN_PAUSE");

    // Control: a clean WAL has no walError.
    const cleanWal = join(mkdtempSync(join(WORK, "h-clean-")), "wal.jsonl");
    writeFileSync(cleanWal, "");
    const clean = await status(cleanWal);
    expect(clean.walError).toBeUndefined();
    expect(clean.unresolvedOutcomeUnknownCount).toBe(0);
  });

  // ------------------------------------------------------------------------------------------- (k9) pipe name
  it.runIf(IS_WIN)(
    "(k9-pipe) Windows: a ticket naming any pipe but its own instance's is unverifiable and is never connected to",
    async () => {
      const id = await realIdentity();
      const holderId = "a1".repeat(16);
      // A decoy that listens under a well-formed SDK name of ANOTHER instance, counting connections.
      const decoyName = `\\\\.\\pipe\\foundry-x402-${"b2".repeat(16)}`;
      let decoyConnections = 0;
      const decoy = createServer((s) => {
        decoyConnections += 1;
        s.destroy();
      });
      servers.push(decoy);
      await new Promise<void>((res, rej) => {
        decoy.once("error", rej);
        decoy.listen(decoyName, () => res());
      });
      expect(await connectsTo(decoyName)).toBe(true);
      await sleep(50);
      decoyConnections = 0;

      const b = await startChild();
      // pid: this live process, so kill(pid, 0) succeeds and the pipe is what decides.
      const base = { ...id, pid: process.pid, instanceId: holderId };
      const variants: Record<string, string> = {
        decoyListening: decoyName, // without the check: "connected" -> alive
        nobodyListening: `\\\\.\\pipe\\p02d8-nowhere-${"c3".repeat(16)}`, // without the check: ENOENT -> "dead" -> taken (up to 0.4.7; from 0.4.8 ENOENT ends the same way, so only the decoy tells)
      };
      for (const [name, pipe] of Object.entries(variants)) {
        const wal = newWal(`k9pipe-${name}`);
        await b.run({ op: "paths", wals: [wal] });
        writeTicket(wal, 7, { ...base, pipe });
        const r = await b.run({ op: "lock", wal, diskWaitMs: 600 });
        expect(r, name).toMatchObject({ ok: false, code: "WAL_LOCK_HOLDER_UNVERIFIABLE" });
        expect(ticketNames(wal), name).toEqual(["g-7"]);
      }
      expect(decoyConnections).toBe(0);

      // Sanity: the instance's own pipe name IS judged, that is, connected to: with someone listening under it the
      // holder reads as alive (WAL_LOCK_BUSY, not "unverifiable"), and the listener saw the connection.
      // 0.4.8 (P0-3 A), changed on purpose. Up to 0.4.7 this check had nobody listening and the ticket was taken
      // (ENOENT -> "dead", gen 8). A pid that exists is never called dead on Windows any more, so "nobody listening"
      // now ends like the variants above (WAL_LOCK_HOLDER_UNVERIFIABLE) and would not show that the name was judged.
      const ownName = `\\\\.\\pipe\\foundry-x402-${holderId}`;
      let ownConnections = 0;
      const own = createServer((s) => {
        ownConnections += 1;
        s.destroy();
      });
      servers.push(own);
      await new Promise<void>((res, rej) => {
        own.once("error", rej);
        own.listen(ownName, () => res());
      });
      const wal = newWal("k9pipe-own-name");
      await b.run({ op: "paths", wals: [wal] });
      writeTicket(wal, 7, { ...base, pipe: ownName });
      expect(await b.run({ op: "lock", wal, diskWaitMs: 600 })).toMatchObject({ ok: false, code: "WAL_LOCK_BUSY" });
      expect(ownConnections).toBeGreaterThan(0);
      expect(ticketNames(wal)).toEqual(["g-7"]);
    },
  );

  // ------------------------------------------------------------------------------------------- (k9) unwritable
  it.runIf(!IS_WIN && !IS_ROOT)(
    "(k9-unwritable) POSIX: a lock folder without write permission fails at once with WAL_LOCK_DIR_UNWRITABLE",
    async () => {
      // This process reads its own identity once first (macOS runs sysctl and ps), so the timing below is the lock's.
      expect(await withWalLock(newWal("unwritable-warm"), async () => 1)).toBe(1);
      const wal = newWal("unwritable");
      writeFileSync(wal, "");
      const lockDir = lockDirOf(wal);
      mkdirSync(lockDir);
      chmodSync(lockDir, 0o555);
      try {
        clearSdkDiagnostics();
        let ran = false;
        const t0 = Date.now();
        const err = await withWalLock(wal, async () => {
          ran = true;
        }).then(
          () => null,
          (e: unknown) => e,
        );
        const ms = Date.now() - t0;
        expect(ran).toBe(false);
        expect(err).toBeInstanceOf(WalLockError);
        expect((err as WalLockError).code).toBe("WAL_LOCK_DIR_UNWRITABLE");
        expect(ms).toBeLessThan(2000); // the default wait is 5 s: it did not wait
        expect(readdirSync(lockDir)).toEqual([]);
        expect(getRecentSdkDiagnostics().map((d) => [d.event, d.exceptionType])).toContainEqual([
          "wal_lock_refused",
          "WalLockError:WAL_LOCK_DIR_UNWRITABLE",
        ]);
      } finally {
        chmodSync(lockDir, 0o755);
      }
    },
  );

  // ------------------------------------------------------------------------------------------- (k9) diagnostics
  it("(k9-diag) REENTRANT leaves wal_lock_refused, and a lost lock leaves wal_lock_lost", async () => {
    const wal = newWal("k9diag");
    clearSdkDiagnostics();
    const inner = await withWalLock(wal, async () =>
      withWalLock(wal, async () => "entered").then(
        (v) => v,
        (e: unknown) => (e as WalLockError).code,
      ),
    );
    expect(inner).toBe("WAL_LOCK_REENTRANT");
    expect(getRecentSdkDiagnostics().filter((d) => d.event === "wal_lock_refused").map((d) => d.exceptionType)).toEqual([
      "WalLockError:WAL_LOCK_REENTRANT",
    ]);

    clearSdkDiagnostics();
    const lost = await withWalLock(wal, async (ctx) => {
      // Someone else's ticket appears above ours (a person's mistake, or a stale view): this call is no longer the holder.
      writeFileSync(
        join(lockDirOf(wal), `g-${ctx.gen + 1}`),
        JSON.stringify({ v: 1, gen: ctx.gen + 1, instanceId: "e".repeat(32), pid: 1, platform: "none", acquiredAtMs: Date.now() }),
      );
      return ctx.assertHeld().then(
        () => "still held",
        (e: unknown) => (e as WalLockError).code,
      );
    });
    expect(lost).toBe("WAL_LOCK_LOST");
    expect(getRecentSdkDiagnostics().filter((d) => d.event === "wal_lock_lost").map((d) => d.exceptionType)).toEqual([
      "WalLockError:WAL_LOCK_LOST",
    ]);
  });
});
