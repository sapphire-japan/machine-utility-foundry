import { recordSdkDiagnostic } from "./diagnostics.js";

/**
 * Cross-process lock for one JSONL WAL file (P0-2).
 *
 * Disk protocol (`<real WAL path>.lock.d/`):
 *  - `g-<n>`: generation ticket (one JSON line). The holder is the writer of the highest `g-<n>`.
 *  - `g-<n>.<instanceId>.rel`: release marker. A ticket counts as released only when the marker's
 *    instanceId matches the instanceId inside the ticket.
 *  - `t-<instanceId>-<rand>`: temporary file used to place a ticket atomically with `link`.
 * Nobody ever deletes or rewrites another process's live ticket. Taking over means placing the next
 * generation, and `link` / `open(wx)` lets exactly one process place it. A holder is passed over only
 * when it is released, or when its death is proven by OS evidence (never by time).
 * After placing `g-<n+1>`, the placer checks that `g-<n>` is still the very ticket it judged (same writer, and its
 * release marker if it was "released"). If not, it removes its own `g-<n+1>` again, so the `g-<n>` holder holds
 * again and is judged like any ticket (05r J4).
 */

export type WalLockErrorCode =
  | "WAL_LOCK_BUSY"
  | "WAL_LOCK_HOLDER_UNVERIFIABLE"
  | "WAL_LOCK_RELEASE_STUCK"
  | "WAL_LOCK_REENTRANT"
  | "WAL_LOCK_LOST"
  /** The WAL file has more than one hard link: each path would get its own lock (05r J5). Nothing is signed. */
  | "WAL_LOCK_HARD_LINKED"
  /** The lock folder cannot be written (no permission, full or read-only disk; 05z K9). Nothing is signed. */
  | "WAL_LOCK_DIR_UNWRITABLE"
  /**
   * The WAL has a patch whose record is missing and whose authorization may still be valid: no payment is
   * signed until that window ends (03-design 6; code added in 05z K9).
   */
  | "WAL_ORPHAN_PAUSE"
  /**
   * The WAL was compacted more than once while a paid call waited, so whether the same call was paid meanwhile
   * is not known (05z K2). Nothing is signed; not to be retried at another URL or at once.
   */
  | "WAL_COMPACTED_WHILE_WAITING"
  /**
   * The WAL could not be read or written while a paid call checked it (for example a reader or AV holding the
   * file, or a damaged line), so whether the same call was paid by another process is not known. Nothing is
   * signed; failover does not go on (review of 05z).
   */
  | "WAL_UNREADABLE"
  /**
   * The store has a payment lock but no `walView` (for example an object wrapping FileWriteAheadPaymentStore).
   * Without the view, a paid call cannot tell the same call run by another process at the same time, so paid
   * calls are refused before signing (05ze decision 1). Fix: pass `walView` through the wrapper too.
   */
  | "WAL_STORE_WITHOUT_VIEW";

/**
 * 05zzp P10: how a paid call refused with WAL_LOCK_BUSY tells the caller to go on. Calling again at once could pay a
 * call that another process has paid meanwhile (a call made after that payment settled is a new call), so it does
 * not hurry the caller; it names no tool (foundry_wallet_status shows only this process's own records).
 */
export const BUSY_RETRY_ADVICE =
  "If this exact call may also have been sent by another process, check whether it was paid before calling it again; otherwise, try again.";

export class WalLockError extends Error {
  public readonly code: WalLockErrorCode;
  constructor(code: WalLockErrorCode, message: string) {
    super(message);
    this.name = "WalLockError";
    this.code = code;
  }
}

export interface WalLockContext {
  /**
   * The WAL path the caller passed to `withWalLock`, made absolute (`path.resolve`; it may be a link). Used
   * only to find this lock again.
   */
  readonly walPath: string;
  /**
   * Real path of the WAL file (symlinks followed) when the lock was taken. Every read and write inside the
   * lock uses this path, even if the link is later cut or pointed elsewhere (05g G1).
   */
  readonly realWalPath: string;
  /** Generation number of the ticket this call holds. */
  readonly gen: number;
  /** True while this call is still the holder on disk. */
  isHeld(): Promise<boolean>;
  /** Throws `WalLockError("WAL_LOCK_LOST")` unless this call is still the holder on disk. */
  assertHeld(): Promise<void>;
  /**
   * 05z K7: throws `WalLockError("WAL_LOCK_LOST")` unless `st` (the fstat of a handle just opened on
   * `realWalPath`) is the very file the lock was taken on (same dev and ino). A WAL whose entry was replaced
   * meanwhile (by a link to another file, or another file) is never written to, and nothing is sent.
   */
  assertSameWal(st: { dev: bigint | number; ino: bigint | number }): void;
  /** After this holder replaced the WAL with its own compacted file: that file (by its fstat) is the WAL now. */
  walReplaced(st: { dev: bigint | number; ino: bigint | number }): void;
}

export interface WalLockOptions {
  /** Maximum wait for the on-disk lock held by another process (default 5000 ms). */
  diskWaitMs?: number;
}

export interface WalLockTicket {
  v: 1;
  gen: number;
  instanceId: string;
  pid: number;
  platform: string;
  acquiredAtMs: number;
  kernelId?: string;
  pidNs?: string;
  /** 05zzp P12 (Linux). A ticket without it (written before) counts as "none". */
  timeNs?: string;
  startTicks?: string;
  lstart?: string;
  machineGuid?: string;
  bootSec?: number;
  pipe?: string;
}

type Verdict = "released" | "dead" | "alive" | "unknown" | "unverifiable";

const DEFAULT_DISK_WAIT_MS = 5000;
const CHILD_TIMEOUT_MS = 1000;
/** Reading this process's own identity happens once per process; reg.exe can take over 2 s on a busy Windows PC. */
const IDENTITY_TIMEOUT_MS = 5000;
/** An incomplete own identity is read again at most this often. */
const IDENTITY_RETRY_MS = 60_000;
const PS_MIN_INTERVAL_MS = 1000;
/**
 * 05zzp P13-1: a clock that only goes forward, for how long this process waits (the lock wait's deadline and what
 * is left of it) and how old its own readings are (its identity, macOS's `ps`). The wall clock (Date.now) stays only
 * where a time is written in a ticket or compared with a file's time.
 */
const monoNow = (): number => performance.now();
const TMP_GARBAGE_AGE_MS = 60_000;
const WIN_BOOT_TOLERANCE_SEC = 2;
const FIXED_CHILD_ENV = { LC_ALL: "C", LANG: "C", TZ: "UTC", PATH: "/usr/bin:/bin" };
const TICKET_RE = /^g-(\d{1,15})$/;
const REL_RE = /^g-(\d{1,15})\.([0-9a-f]{32})\.rel$/;
const TMP_RE = /^t-[0-9a-f]{32}-[0-9a-f]{8,}$/;
const INSTANCE_RE = /^[0-9a-f]{32}$/;
const LSTART_RE = /^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}$/;

/* ---------------------------------------------------------------- node modules (loaded lazily) */

interface FsStat {
  dev: bigint | number;
  ino: bigint | number;
  nlink: bigint | number;
  mtimeMs: number;
  isSymbolicLink(): boolean;
}
interface FsHandle {
  writeFile(data: string): Promise<void>;
  truncate(len?: number): Promise<void>;
  write(buffer: Uint8Array, offset: number, length: number, position: number): Promise<{ bytesWritten: number }>;
  close(): Promise<void>;
}
interface FsMod {
  open(path: string, flags: string, mode?: number): Promise<FsHandle>;
  readFile(path: string, encoding: "utf8"): Promise<string>;
  writeFile(path: string, data: string, options: { flag: string; mode?: number }): Promise<void>;
  mkdir(path: string, options: { recursive: boolean }): Promise<unknown>;
  stat(path: string, options?: { bigint?: boolean }): Promise<FsStat>;
  lstat(path: string, options?: { bigint?: boolean }): Promise<FsStat>;
  readdir(path: string): Promise<string[]>;
  readlink(path: string): Promise<string>;
  realpath(path: string): Promise<string>;
  link(existing: string, target: string): Promise<void>;
  unlink(path: string): Promise<void>;
}
interface PathMod {
  dirname(p: string): string;
  join(...p: string[]): string;
  resolve(...p: string[]): string;
}
interface OsMod {
  uptime(): number;
}
interface SocketLike {
  on(ev: string, cb: (arg?: unknown) => void): unknown;
  destroy(): void;
}
interface ServerLike {
  on(ev: string, cb: (arg?: unknown) => void): unknown;
  listen(path: string, cb: () => void): unknown;
  unref(): unknown;
}
interface NetMod {
  createServer(onConn: (s: SocketLike) => void): ServerLike;
  connect(path: string): SocketLike;
}
interface CpMod {
  execFile(
    file: string,
    args: string[],
    options: Record<string, unknown>,
    cb: (err: unknown, stdout: string) => void,
  ): unknown;
}
interface AlsLike<T> {
  getStore(): T | undefined;
  run<R>(store: T, fn: () => R): R;
}
interface AsyncHooksMod {
  AsyncLocalStorage: new <T>() => AlsLike<T>;
}
interface ProcessLike {
  pid: number;
  platform: string;
  env: Record<string, string | undefined>;
  kill(pid: number, signal: number): boolean;
}
interface Mods {
  fs: FsMod;
  path: PathMod;
  os: OsMod;
  net: NetMod;
  cp: CpMod;
  als: AlsLike<ReadonlyMap<string, WalLockContext>>;
}

let modsPromise: Promise<Mods> | null = null;
/** The modules once loaded (05zx B1: read without waiting by `holdsNoWalLockNow`). */
let modsLoaded: Mods | null = null;

/** `process.getBuiltinModule` (Node 20.16+, 22.3+), or null where the runtime has none (05zzk P2). */
export function builtinModuleGetter(): ((id: string) => unknown) | null {
  try {
    const p = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process;
    return typeof p?.getBuiltinModule === "function" ? (id: string) => p.getBuiltinModule!(id) : null;
  } catch {
    return null;
  }
}

/**
 * 05zzk P2: loads this module's Node modules synchronously where the runtime can (`process.getBuiltinModule`), so
 * that the lock store (als) exists in the same tick as a store is made. One set of modules per process: an import
 * started before keeps (and returns) the same set. Returns whether they are loaded now.
 */
export function loadWalLockModulesNow(): boolean {
  if (modsLoaded) return true;
  const get = builtinModuleGetter();
  if (!get) return false;
  try {
    const ah = get("node:async_hooks") as AsyncHooksMod;
    modsLoaded = {
      fs: get("node:fs/promises") as FsMod,
      path: get("node:path") as PathMod,
      os: get("node:os") as OsMod,
      net: get("node:net") as NetMod,
      cp: get("node:child_process") as CpMod,
      als: new ah.AsyncLocalStorage<ReadonlyMap<string, WalLockContext>>(),
    };
    modsPromise ??= Promise.resolve(modsLoaded);
    return true;
  } catch {
    return false;
  }
}

function loadMods(): Promise<Mods> {
  if (!modsPromise && loadWalLockModulesNow()) return modsPromise!;
  if (!modsPromise) {
    modsPromise = (async () => {
      const imp = (spec: string) => import(spec) as Promise<unknown>;
      const [fs, path, os, net, cp, ah] = await Promise.all([
        imp("node:fs/promises"),
        imp("node:path"),
        imp("node:os"),
        imp("node:net"),
        imp("node:child_process"),
        imp("node:async_hooks"),
      ]);
      // One lock store (als) per process: if the modules were loaded synchronously meanwhile, those are kept.
      if (modsLoaded) return modsLoaded;
      const AsyncLocalStorage = (ah as AsyncHooksMod).AsyncLocalStorage;
      modsLoaded = {
        fs: fs as FsMod,
        path: path as PathMod,
        os: os as OsMod,
        net: net as NetMod,
        cp: cp as CpMod,
        als: new AsyncLocalStorage<ReadonlyMap<string, WalLockContext>>(),
      };
      return modsLoaded;
    })();
    modsPromise.catch(() => {
      modsPromise = null;
    });
  }
  return modsPromise;
}

function proc(): ProcessLike {
  return (globalThis as unknown as { process: ProcessLike }).process;
}

function errCode(err: unknown): string | undefined {
  const c = (err as { code?: unknown } | null)?.code;
  return typeof c === "string" ? c : undefined;
}

function randomHex(bytes: number): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b); // the global Web Crypto (Node 20+), typed by both the SDK and the repo tsconfig
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/* ---------------------------------------------------------------- identity of this process */

const INSTANCE_ID = randomHex(16);

export function getWalLockInstanceId(): string {
  return INSTANCE_ID;
}

interface StaticIdentity {
  kernelId?: string;
  pidNs?: string;
  /**
   * 05zzp P12 (Linux): the time namespace (`readlink /proc/self/ns/time`), or "none" where the kernel has none
   * (ENOENT). Unknown (undefined) when it could not be read otherwise: then no ticket is judged (unverifiable).
   */
  timeNs?: string;
  startTicks?: string;
  lstart?: string;
  machineGuid?: string;
  pipe?: string;
}

let staticIdentityCache: { id: StaticIdentity; complete: boolean; atMs: number } | null = null;
let staticIdentityInFlight: Promise<StaticIdentity> | null = null;
const pipeNameOf = (instanceId: string) => `\\\\.\\pipe\\foundry-x402-${instanceId}`;
const PIPE_NAME = pipeNameOf(INSTANCE_ID);
let pipeServer: ServerLike | null = null;

function runChild(
  mods: Mods,
  file: string,
  args: string[],
  env?: Record<string, string>,
  timeoutMs = CHILD_TIMEOUT_MS,
) {
  return new Promise<string | null>((resolve) => {
    try {
      mods.cp.execFile(
        file,
        args,
        {
          timeout: timeoutMs,
          windowsHide: true,
          shell: false,
          encoding: "utf8",
          maxBuffer: 64 * 1024,
          ...(env ? { env } : {}),
        },
        (err, stdout) => resolve(err ? null : typeof stdout === "string" ? stdout : null),
      );
    } catch {
      resolve(null);
    }
  });
}

/** Parses `/proc/<pid>/stat`, counting fields after the LAST `)` (comm may contain spaces/parens). */
export function parseProcStat(raw: string): { state: string; startTicks: string } | null {
  const i = raw.lastIndexOf(")");
  if (i < 0) return null;
  const f = raw.slice(i + 1).trim().split(/\s+/);
  // field 3 (state) is f[0]; field 22 (starttime) is f[19]
  if (f.length < 20 || !f[0] || !/^\d+$/.test(f[19] ?? "")) return null;
  return { state: f[0], startTicks: f[19]! };
}

/** Parses `ps -o stat= -o lstart=` output. Returns null unless it has the exact expected shape. */
export function parsePsStatLstart(out: string): { stat: string; lstart: string } | null {
  const line = out.trim();
  const m = /^(\S+)\s+(.+)$/.exec(line);
  if (!m) return null;
  const lstart = m[2]!.replace(/\s+/g, " ").trim();
  if (!LSTART_RE.test(lstart)) return null;
  return { stat: m[1]!, lstart };
}

async function readPsStatLstart(mods: Mods, pid: number, timeoutMs = CHILD_TIMEOUT_MS) {
  const args = ["-o", "stat=", "-o", "lstart=", "-p", String(pid)];
  const out = await runChild(mods, "/bin/ps", args, FIXED_CHILD_ENV, timeoutMs);
  return out ? parsePsStatLstart(out) : null;
}

function windowsBootSec(mods: Mods): number {
  return Math.round((Date.now() - mods.os.uptime() * 1000) / 1000);
}

function ensureWindowsPipe(mods: Mods): Promise<string | undefined> {
  return new Promise((resolve) => {
    const name = PIPE_NAME;
    let listening = false;
    let server: ServerLike;
    try {
      server = mods.net.createServer((s) => {
        s.on("error", () => {});
        s.destroy();
      });
    } catch {
      resolve(undefined);
      return;
    }
    server.on("error", (err) => {
      if (!listening) {
        resolve(undefined);
      } else {
        // Never close a pipe that has been written into a ticket: to a waiter of 0.4.7 a missing pipe means
        // "dead"; from 0.4.8 on it means "cannot be checked" while this process lives.
        recordSdkDiagnostic("wal_lock_pipe_error", err);
      }
    });
    server.listen(name, () => {
      listening = true;
      server.unref();
      pipeServer = server;
      resolve(name);
    });
  });
}

async function gatherStaticIdentity(mods: Mods): Promise<StaticIdentity> {
  const p = proc();
  const id: StaticIdentity = {};
  if (p.platform === "linux") {
    try {
      const bootId = (await mods.fs.readFile("/proc/sys/kernel/random/boot_id", "utf8")).trim();
      if (bootId) id.kernelId = bootId;
    } catch {}
    try {
      id.pidNs = await mods.fs.readlink("/proc/self/ns/pid");
    } catch {}
    // 05zzp P12: a process in another time namespace sees other start times; its tickets are not judged here.
    try {
      id.timeNs = await mods.fs.readlink("/proc/self/ns/time");
    } catch (err) {
      if (errCode(err) === "ENOENT") id.timeNs = "none";
    }
    try {
      const st = parseProcStat(await mods.fs.readFile(`/proc/${p.pid}/stat`, "utf8"));
      if (st) id.startTicks = st.startTicks;
    } catch {}
  } else if (p.platform === "darwin") {
    const sysctl = ["-n", "kern.bootsessionuuid"];
    const uuid = (await runChild(mods, "/usr/sbin/sysctl", sysctl, FIXED_CHILD_ENV, IDENTITY_TIMEOUT_MS))?.trim();
    if (uuid && /^[0-9A-Fa-f-]{36}$/.test(uuid)) id.kernelId = uuid;
    const ps = await readPsStatLstart(mods, p.pid, IDENTITY_TIMEOUT_MS);
    if (ps) id.lstart = ps.lstart;
  } else if (p.platform === "win32") {
    const root = p.env.SystemRoot || p.env.SYSTEMROOT || "C:\\Windows";
    const regArgs = ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"];
    const out = await runChild(mods, `${root}\\System32\\reg.exe`, regArgs, undefined, IDENTITY_TIMEOUT_MS);
    const m = out ? /MachineGuid\s+REG_SZ\s+([0-9A-Fa-f-]{36})/.exec(out) : null;
    if (m) id.machineGuid = m[1]!.toLowerCase();
    // One pipe per process for its whole life (never closed once named in a ticket).
    id.pipe = pipeServer ? PIPE_NAME : await ensureWindowsPipe(mods);
  }
  return id;
}

function identityComplete(id: StaticIdentity): boolean {
  const platform = proc().platform;
  if (platform === "linux") return Boolean(id.kernelId && id.pidNs && id.timeNs && id.startTicks);
  if (platform === "darwin") return Boolean(id.kernelId && id.lstart);
  if (platform === "win32") return Boolean(id.machineGuid && id.pipe);
  return true;
}

/**
 * This process's own identity. A complete one is kept for the life of the process. An incomplete one
 * (a child process timed out or could not start) is used as it is, and read again after IDENTITY_RETRY_MS,
 * so one slow moment does not leave every later ticket of this process without its identity.
 */
function getStaticIdentity(mods: Mods): Promise<StaticIdentity> {
  const c = staticIdentityCache;
  if (c && (c.complete || monoNow() - c.atMs < IDENTITY_RETRY_MS)) return Promise.resolve(c.id);
  if (!staticIdentityInFlight) {
    staticIdentityInFlight = gatherStaticIdentity(mods)
      .then((id) => {
        const complete = identityComplete(id);
        staticIdentityCache = { id, complete, atMs: monoNow() };
        if (!complete) {
          recordSdkDiagnostic("wal_lock_identity_incomplete", new WalLockError("WAL_LOCK_BUSY", "own identity incomplete"));
        }
        return id;
      })
      .finally(() => {
        staticIdentityInFlight = null;
      });
  }
  return staticIdentityInFlight;
}

async function buildTicket(mods: Mods, gen: number): Promise<WalLockTicket> {
  const p = proc();
  const s = await getStaticIdentity(mods);
  const t: WalLockTicket = {
    v: 1,
    gen,
    instanceId: INSTANCE_ID,
    pid: p.pid,
    platform: p.platform,
    acquiredAtMs: Date.now(),
    ...s,
  };
  if (p.platform === "win32") t.bootSec = windowsBootSec(mods);
  return t;
}

/* ---------------------------------------------------------------- judging another holder */

function parseTicket(raw: string): WalLockTicket | null {
  try {
    const t = JSON.parse(raw) as WalLockTicket;
    if (
      !t ||
      t.v !== 1 ||
      typeof t.gen !== "number" ||
      typeof t.instanceId !== "string" ||
      !INSTANCE_RE.test(t.instanceId) ||
      typeof t.platform !== "string"
    ) {
      return null;
    }
    return t;
  } catch {
    return null;
  }
}

/** Same running kernel (and pid namespace) as this process? Only then can pids be checked. */
function samePlace(mods: Mods, me: StaticIdentity, t: WalLockTicket): boolean {
  const p = proc();
  if (t.platform !== p.platform) return false;
  if (p.platform === "linux") {
    // 05zzp P12: and the same time namespace (a ticket written before it was recorded counts as "none").
    return Boolean(
      me.kernelId &&
        me.pidNs &&
        me.timeNs &&
        t.kernelId === me.kernelId &&
        t.pidNs === me.pidNs &&
        (t.timeNs ?? "none") === me.timeNs,
    );
  }
  if (p.platform === "darwin") {
    return Boolean(me.kernelId && t.kernelId === me.kernelId);
  }
  if (p.platform === "win32") {
    if (!me.machineGuid || t.machineGuid !== me.machineGuid || typeof t.bootSec !== "number") return false;
    return Math.abs(t.bootSec - windowsBootSec(mods)) <= WIN_BOOT_TOLERANCE_SEC;
  }
  return false;
}

function probeWindowsPipe(mods: Mods, pipe: string): Promise<"enoent" | "connected" | "other"> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: "enoent" | "connected" | "other", s?: SocketLike) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        s?.destroy();
      } catch {}
      resolve(v);
    };
    let sock: SocketLike | undefined;
    const timer = setTimeout(() => finish("other", sock), CHILD_TIMEOUT_MS);
    try {
      sock = mods.net.connect(pipe);
      sock.on("connect", () => finish("connected", sock));
      sock.on("error", (e) => finish(errCode(e) === "ENOENT" ? "enoent" : "other", sock));
    } catch {
      finish("other");
    }
  });
}

/**
 * macOS: what `ps` said about a pid, read at most once per PS_MIN_INTERVAL_MS. Only the reading is kept, never a
 * verdict: every ticket is judged against it on the spot, so two tickets with the same pid and instanceId but
 * different evidence never share an answer (05n 1, 05r J6).
 */
const psCache = new Map<number, { atMs: number; ps: { stat: string; lstart: string } | null }>();

async function judgeHolder(mods: Mods, t: WalLockTicket): Promise<Verdict> {
  if (t.instanceId === INSTANCE_ID) return "alive";
  const me = await getStaticIdentity(mods);
  if (!samePlace(mods, me, t)) return "unverifiable";
  if (!Number.isInteger(t.pid) || t.pid <= 0) return "unverifiable";

  let exists = false;
  try {
    proc().kill(t.pid, 0);
    exists = true;
  } catch (err) {
    const code = errCode(err);
    if (code === "ESRCH") return "dead";
    if (code === "EPERM") exists = true;
    else return "unknown";
  }
  if (!exists) return "unknown";

  const platform = proc().platform;
  if (platform === "linux") {
    let st: ReturnType<typeof parseProcStat> = null;
    try {
      st = parseProcStat(await mods.fs.readFile(`/proc/${t.pid}/stat`, "utf8"));
    } catch {
      return "unknown";
    }
    if (!st) return "unknown";
    if (st.state === "Z") return "dead";
    if (t.startTicks !== undefined && st.startTicks !== t.startTicks) return "dead";
    return "alive";
  }
  if (platform === "darwin") {
    const judgePs = (ps: { stat: string; lstart: string } | null): Verdict => {
      if (!ps) return "unknown";
      if (ps.stat.startsWith("Z")) return "dead";
      if (t.lstart !== undefined && ps.lstart !== t.lstart) return "dead";
      return "alive";
    };
    const cached = psCache.get(t.pid);
    if (cached && monoNow() - cached.atMs < PS_MIN_INTERVAL_MS) {
      const v = judgePs(cached.ps);
      // A cached reading may only hold a ticket back. "dead" is said only from a fresh reading: within the
      // interval the pid may have been reused by the process that wrote this ticket.
      if (v !== "dead") return v;
    }
    const ps = await readPsStatLstart(mods, t.pid);
    if (psCache.size > 256) psCache.clear();
    psCache.set(t.pid, { atMs: monoNow(), ps });
    return judgePs(ps);
  }
  if (platform === "win32") {
    if (!t.pipe) return "unknown";
    // 05z K9: only the pipe name this SDK writes for that instance is ever connected to (never a remote
    // \\server\pipe\..., never another name): anything else is not a ticket this SDK can judge.
    if (t.pipe !== pipeNameOf(t.instanceId)) return "unverifiable";
    const r = await probeWindowsPipe(mods, t.pipe);
    // 0.4.8 (P0-3 A): the pid exists (checked above), so ENOENT from the pipe is no proof that the holder died. The
    // pipe of a holder that is alive and answering gives ENOENT too at times (measured on an ordinary Windows PC
    // with 64 probes at once; reported from a sandbox from the fifth probe on), and 0.4.7, which said "dead" here,
    // was seen to take a living holder's lock. Nothing in a Windows ticket tells this apart from a dead holder
    // whose pid another process has now, so the ticket is never passed over: WAL_LOCK_HOLDER_UNVERIFIABLE when
    // every probe of the wait ended like this (README, "Lock recovery"), WAL_LOCK_BUSY otherwise. A holder whose
    // pid is gone is still "dead" (ESRCH above), so the case frees itself once no process has that pid, as long as
    // samePlace() above still holds. It no longer holds for a ticket written before the wall clock was set by more
    // than WIN_BOOT_TOLERANCE_SEC (seconds are rounded, so up to a second more): such a ticket is never passed over,
    // on top or below a released one (liveYounger), and a person clears the lock (tests (c4), (c5)).
    if (r === "enoent") return "unverifiable";
    if (r === "connected") return "alive";
    return "unknown";
  }
  return "unknown";
}

/* ---------------------------------------------------------------- disk protocol */

interface DirView {
  maxGen: number;
  tickets: Set<number>;
  rels: Set<string>;
  tmps: string[];
}

async function readDir(mods: Mods, lockDir: string): Promise<DirView> {
  const names = await mods.fs.readdir(lockDir);
  const view: DirView = { maxGen: 0, tickets: new Set(), rels: new Set(), tmps: [] };
  for (const name of names) {
    const tm = TICKET_RE.exec(name);
    if (tm) {
      const g = Number(tm[1]);
      view.tickets.add(g);
      if (g > view.maxGen) view.maxGen = g;
      continue;
    }
    if (REL_RE.test(name)) view.rels.add(name);
    else if (TMP_RE.test(name)) view.tmps.push(name);
  }
  return view;
}

async function readTicket(mods: Mods, lockDir: string, gen: number): Promise<WalLockTicket | null> {
  try {
    return parseTicket(await mods.fs.readFile(mods.path.join(lockDir, `g-${gen}`), "utf8"));
  } catch {
    return null;
  }
}

const relName = (gen: number, instanceId: string) => `g-${gen}.${instanceId}.rel`;

async function writeOwnRel(mods: Mods, lockDir: string, gen: number): Promise<boolean> {
  try {
    await mods.fs.writeFile(mods.path.join(lockDir, relName(gen, INSTANCE_ID)), "", {
      flag: "wx",
      mode: 0o600,
    });
    return true;
  } catch (err) {
    return errCode(err) === "EEXIST";
  }
}

const LINK_UNSUPPORTED = new Set(["EPERM", "ENOTSUP", "ENOSYS", "EXDEV", "EOPNOTSUPP"]);
/** A lock folder that cannot be written: waiting does not help, and "busy" would mislead (05z K9). */
const DIR_UNWRITABLE = new Set(["EACCES", "ENOSPC", "EROFS", "EDQUOT"]);

function dirUnwritable(lockDir: string, code: string): WalLockError {
  return new WalLockError(
    "WAL_LOCK_DIR_UNWRITABLE",
    `The payment lock folder ${lockDir} cannot be written (${code}: no permission, a full disk or a read-only file system); no payment was signed. Make the folder next to the WAL writable.`,
  );
}

/** Places `g-<gen>` holding `json`. True only if THIS call created it. */
async function placeTicket(mods: Mods, lockDir: string, gen: number, json: string): Promise<boolean> {
  const target = mods.path.join(lockDir, `g-${gen}`);
  const tmp = mods.path.join(lockDir, `t-${INSTANCE_ID}-${randomHex(4)}`);
  let linkCode: string | undefined;
  let tmpWritten = false;
  try {
    await mods.fs.writeFile(tmp, json, { flag: "wx", mode: 0o600 });
    tmpWritten = true;
    await mods.fs.link(tmp, target);
    return true;
  } catch (err) {
    const code = errCode(err);
    if (code && DIR_UNWRITABLE.has(code)) {
      if (tmpWritten) await mods.fs.unlink(tmp).catch(() => {});
      throw dirUnwritable(lockDir, code);
    }
    linkCode = tmpWritten ? code : "TMP_FAILED";
  } finally {
    if (tmpWritten) {
      try {
        await mods.fs.unlink(tmp);
      } catch {}
    }
  }
  if (linkCode === "EEXIST" || linkCode === undefined) return false;
  if (!LINK_UNSUPPORTED.has(linkCode) && linkCode !== "TMP_FAILED") return false;
  // Fallback for file systems without hard links: O_EXCL create, then write.
  let handle: FsHandle;
  try {
    handle = await mods.fs.open(target, "wx", 0o600);
  } catch (err) {
    const code = errCode(err);
    if (code && DIR_UNWRITABLE.has(code)) throw dirUnwritable(lockDir, code);
    return false;
  }
  // Always the whole ticket from byte 0 of an emptied file: a second try after a partial write must replace the
  // first bytes, never append after them (05r J9).
  const writeWhole = async () => {
    const bytes = new TextEncoder().encode(json);
    await handle.truncate(0);
    for (let off = 0; off < bytes.length; ) {
      const { bytesWritten } = await handle.write(bytes, off, bytes.length - off, off);
      if (!(bytesWritten > 0)) throw new Error("lock ticket write made no progress");
      off += bytesWritten;
    }
  };
  try {
    await writeWhole();
  } catch (err) {
    // The ticket exists but may be partial; others will treat it as unreadable and wait.
    recordSdkDiagnostic("wal_lock_ticket_write_failed", err);
    try {
      await writeWhole();
    } catch {}
  } finally {
    try {
      await handle.close();
    } catch {}
  }
  return true;
}

async function cleanup(mods: Mods, lockDir: string, myGen: number): Promise<void> {
  let view: DirView;
  try {
    view = await readDir(mods, lockDir);
  } catch {
    return;
  }
  const limit = myGen - 2;
  for (const g of view.tickets) {
    if (g <= limit) {
      try {
        await mods.fs.unlink(mods.path.join(lockDir, `g-${g}`));
      } catch {}
    }
  }
  for (const r of view.rels) {
    const g = Number(REL_RE.exec(r)![1]);
    if (g <= limit) {
      try {
        await mods.fs.unlink(mods.path.join(lockDir, r));
      } catch {}
    }
  }
  for (const t of view.tmps) {
    const p = mods.path.join(lockDir, t);
    try {
      const st = await mods.fs.stat(p);
      if (Date.now() - st.mtimeMs > TMP_GARBAGE_AGE_MS) await mods.fs.unlink(p);
    } catch {}
  }
}

async function isHeldOnDisk(mods: Mods, lockDir: string, gen: number): Promise<boolean> {
  try {
    const view = await readDir(mods, lockDir);
    if (view.maxGen !== gen) return false;
    if (view.rels.has(relName(gen, INSTANCE_ID))) return false;
    const t = await readTicket(mods, lockDir, gen);
    return t !== null && t.instanceId === INSTANCE_ID;
  } catch {
    return false;
  }
}

const stuckReleases = new Set<string>();

function scheduleBackgroundRelease(mods: Mods, lockDir: string, gen: number): void {
  const key = `${lockDir}#${gen}`;
  if (stuckReleases.has(key)) return;
  stuckReleases.add(key);
  const attempt = () => {
    const timer = setTimeout(async () => {
      if (await writeOwnRel(mods, lockDir, gen)) {
        stuckReleases.delete(key);
      } else {
        attempt(); // strictly serial: the next try is scheduled only after this one finished
      }
    }, 1000);
    (timer as unknown as { unref?: () => void }).unref?.();
  };
  attempt();
}

async function releaseDisk(mods: Mods, lockDir: string, gen: number): Promise<void> {
  if (await writeOwnRel(mods, lockDir, gen)) return;
  await sleep(50);
  if (await writeOwnRel(mods, lockDir, gen)) return;
  recordSdkDiagnostic("wal_lock_release_stuck", new WalLockError("WAL_LOCK_RELEASE_STUCK", "release marker not written"));
  scheduleBackgroundRelease(mods, lockDir, gen);
}

function hasStuckRelease(lockDir: string): boolean {
  for (const k of stuckReleases) if (k.startsWith(`${lockDir}#`)) return true;
  return false;
}

/**
 * Takes this process's own `g-<gen>` away (05r J4, 05z K5). Only a file that still reads as this process's
 * ticket is removed. True when it is gone (or is no longer ours); false if removing failed three times.
 */
async function removeOwnTicket(mods: Mods, lockDir: string, gen: number): Promise<boolean> {
  const file = mods.path.join(lockDir, `g-${gen}`);
  for (let attempt = 1; ; attempt++) {
    let raw: string;
    try {
      raw = await mods.fs.readFile(file, "utf8");
    } catch (err) {
      if (errCode(err) === "ENOENT") return true;
      raw = "";
    }
    const t = parseTicket(raw);
    if (t && t.instanceId !== INSTANCE_ID) return true; // not ours: never touched
    try {
      await mods.fs.unlink(file);
      return true;
    } catch (err) {
      if (errCode(err) === "ENOENT") return true;
      if (attempt >= 3) return false;
    }
    await sleep(20 * attempt);
  }
}

/** Keeps trying to take a stranded own ticket away, one try at a time (05z K5). */
function scheduleBackgroundRemoval(mods: Mods, lockDir: string, gen: number): void {
  const key = `${lockDir}#rm-${gen}`;
  if (stuckReleases.has(key)) return;
  stuckReleases.add(key);
  const attempt = () => {
    const timer = setTimeout(async () => {
      if (await removeOwnTicket(mods, lockDir, gen)) {
        stuckReleases.delete(key);
      } else {
        attempt();
      }
    }, 1000);
    (timer as unknown as { unref?: () => void }).unref?.();
  };
  attempt();
}

/**
 * 05z K6: the youngest ticket below `g-<top>` that is neither released nor dead, if any. Normally every ticket
 * below the top is released or dead (nobody places a ticket over a live one); one that is not was passed over by
 * mistake and its holder may still be between its check and its write. This process's own tickets are skipped:
 * it holds none of this folder while it is taking it (one holder per process and folder).
 */
async function liveYounger(
  mods: Mods,
  lockDir: string,
  view: DirView,
  top: number,
): Promise<{ gen: number; instanceId: string | null; verdict: Verdict } | null> {
  const gens = [...view.tickets].filter((g) => g < top).sort((a, b) => b - a);
  for (const g of gens) {
    let raw: string;
    try {
      raw = await mods.fs.readFile(mods.path.join(lockDir, `g-${g}`), "utf8");
    } catch (err) {
      if (errCode(err) === "ENOENT") continue; // removed meanwhile (cleanup)
      return { gen: g, instanceId: null, verdict: "unverifiable" };
    }
    const t = parseTicket(raw);
    if (!t) return { gen: g, instanceId: null, verdict: "unverifiable" };
    if (t.instanceId === INSTANCE_ID) continue;
    if (view.rels.has(relName(g, t.instanceId))) continue;
    const verdict = await judgeHolder(mods, t);
    if (verdict === "dead") continue;
    return { gen: g, instanceId: t.instanceId, verdict };
  }
  return null;
}

async function acquireDisk(mods: Mods, walLabel: string, lockDir: string, diskWaitMs: number): Promise<number> {
  const deadline = monoNow() + diskWaitMs;
  let backoff = 10;
  // The blocking ticket we saw first, and whether it stayed the same and unverifiable throughout.
  let firstBlock: { gen: number; instanceId: string | null } | null = null;
  let sameUnverifiableThroughout = true;
  let lastVerdict: Verdict | null = null;

  for (;;) {
    const view = await readDir(mods, lockDir);
    const n = view.maxGen;
    let proceed = n === 0;
    // The ticket a "pass over g-n" decision was based on (05r J4): its writer and why it was passed over.
    let basis: { instanceId: string; verdict: "released" | "dead" } | null = null;
    if (!proceed) {
      const t = await readTicket(mods, lockDir, n);
      let verdict: Verdict;
      if (t && view.rels.has(relName(n, t.instanceId))) verdict = "released";
      else if (!t) verdict = "unverifiable";
      else verdict = await judgeHolder(mods, t);
      lastVerdict = verdict;
      // 05z K6: a younger ticket that is neither released nor dead is a live holder that someone's ticket was
      // placed over by mistake (a placer that saw an old series of the folder and died before taking its ticket
      // away). Passing over the top one would make two holders: wait for the younger one like for any holder.
      const younger = (verdict === "released" || verdict === "dead") && t ? await liveYounger(mods, lockDir, view, n) : null;
      if ((verdict === "released" || verdict === "dead") && t && !younger) {
        proceed = true;
        basis = { instanceId: t.instanceId, verdict };
      } else {
        if (younger) {
          verdict = younger.verdict;
          lastVerdict = verdict;
        }
        const blockId = younger ?? { gen: n, instanceId: t ? t.instanceId : null };
        if (!firstBlock) firstBlock = blockId;
        if (
          verdict !== "unverifiable" ||
          blockId.gen !== firstBlock.gen ||
          blockId.instanceId !== firstBlock.instanceId
        ) {
          sameUnverifiableThroughout = false;
        }
      }
    }

    if (proceed) {
      const gen = n + 1;
      const ticket = await buildTicket(mods, gen);
      if (await placeTicket(mods, lockDir, gen, JSON.stringify(ticket))) {
        const after = await readDir(mods, lockDir);
        // Taken only if nothing newer appeared AND g-n is still the very ticket the decision was based on: the
        // same writer, and for "released" its own release marker. A same-numbered g-n of a new series (the folder
        // was removed and refilled meanwhile) is a different ticket and may be live: not taken (05q 4, 05r J4).
        let ok = after.maxGen === gen;
        let basisGone = false;
        if (ok && basis) {
          const still = await readTicket(mods, lockDir, n);
          ok =
            still !== null &&
            still.instanceId === basis.instanceId &&
            (basis.verdict === "dead" || after.rels.has(relName(n, basis.instanceId)));
          basisGone = !ok;
        }
        if (basisGone) {
          // Our ticket is on top, but it was placed over a g-n we never judged (it may be live). A release marker
          // would let us, or anyone, pass over it next and hold while that g-n's holder is still between its last
          // check and its write. Take our own ticket away instead: the g-n holder holds again, and it is judged
          // like any other ticket (05r J4).
          // 05z K5: never a release marker here, even if removing fails. Removing is tried a few times; if it
          // still fails, the call is refused and the ticket is removed in the background. Until then it reads as
          // a live holder (this process), so nobody passes over it; if this process dies first, the younger live
          // g-n still holds everyone back (K6).
          recordSdkDiagnostic(
            "wal_lock_basis_changed",
            new WalLockError("WAL_LOCK_BUSY", "the ticket this decision was based on changed; not taken"),
          );
          if (!(await removeOwnTicket(mods, lockDir, gen))) {
            scheduleBackgroundRemoval(mods, lockDir, gen);
            const err = new WalLockError(
              "WAL_LOCK_BUSY",
              `Another foundry-x402 process is using the payment lock for ${walLabel}; no payment was signed. ${BUSY_RETRY_ADVICE}`,
            );
            recordSdkDiagnostic("wal_lock_ticket_remove_failed", err);
            throw err;
          }
          backoff = 10;
          firstBlock = null;
          sameUnverifiableThroughout = true;
          if (monoNow() < deadline) continue;
          throw new WalLockError(
            "WAL_LOCK_BUSY",
            `Another foundry-x402 process is using the payment lock for ${walLabel}; no payment was signed. ${BUSY_RETRY_ADVICE}`,
          );
        }
        // The ticket must read back as ours (the O_EXCL fallback may leave it empty or partial).
        const mine = ok && (await readTicket(mods, lockDir, gen))?.instanceId === INSTANCE_ID;
        if (ok && mine) {
          await cleanup(mods, lockDir, gen);
          return gen;
        }
        if (ok && !mine) {
          recordSdkDiagnostic(
            "wal_lock_ticket_unreadable",
            new WalLockError("WAL_LOCK_BUSY", "own lock ticket did not read back; not taken"),
          );
        }
        // Not taken (stale view, the lock directory was replaced, or an unreadable ticket):
        // never leave a live-looking ticket. 05zzp P8: as every release (a second try, then in the background and
        // RELEASE_STUCK for this process meanwhile), so that a marker that failed once never leaves our ticket live.
        await releaseDisk(mods, lockDir, gen);
      }
      backoff = 10;
      firstBlock = null;
      sameUnverifiableThroughout = true;
      if (monoNow() < deadline) continue;
      throw new WalLockError(
        "WAL_LOCK_BUSY",
        `Another foundry-x402 process is using the payment lock for ${walLabel}; no payment was signed. ${BUSY_RETRY_ADVICE}`,
      );
    }

    if (monoNow() >= deadline) {
      const own = firstBlock?.instanceId === INSTANCE_ID;
      if (own && hasStuckRelease(lockDir)) {
        throw new WalLockError(
          "WAL_LOCK_RELEASE_STUCK",
          `This foundry-x402 process could not release its payment lock for ${walLabel}; no payment was signed. Restart this foundry-x402 process.`,
        );
      }
      if (firstBlock && sameUnverifiableThroughout && lastVerdict === "unverifiable") {
        throw new WalLockError(
          "WAL_LOCK_HOLDER_UNVERIFIABLE",
          "No payment was signed. The payment lock is held by a process this process cannot check. A person must follow the lock recovery steps in the foundry-x402 README.",
        );
      }
      throw new WalLockError(
        "WAL_LOCK_BUSY",
        `Another foundry-x402 process is using the payment lock for ${walLabel}; no payment was signed. ${BUSY_RETRY_ADVICE}`,
      );
    }
    const jitter = Math.floor(Math.random() * 5);
    await sleep(Math.min(backoff, Math.max(1, deadline - monoNow())) + jitter);
    backoff = Math.min(100, backoff * 2);
  }
}

/* ---------------------------------------------------------------- in-process queue + public API */

export interface ResolvedWalLockPaths {
  realWalPath: string;
  lockDir: string;
  key: string;
}

/** Creates the WAL (if missing) and its lock directory, and resolves the real paths and in-process key. */
export async function resolveWalLockPaths(walPath: string): Promise<ResolvedWalLockPaths> {
  const mods = await loadMods();
  let realWalPath: string;
  try {
    realWalPath = await mods.fs.realpath(walPath);
  } catch {
    // Create the WAL only if it is missing. It is never opened for append here: the store appends under the lock.
    await mods.fs.mkdir(mods.path.dirname(walPath), { recursive: true });
    let existed = false;
    try {
      const h = await mods.fs.open(walPath, "wx", 0o600);
      await h.close();
    } catch (err) {
      if (errCode(err) !== "EEXIST") throw err;
      existed = true;
    }
    try {
      realWalPath = await mods.fs.realpath(walPath);
    } catch (err) {
      // A symlink to a file that does not exist yet: "wx" met the link itself (EEXIST) and the target is still
      // missing. Open it once for append, which follows the link and creates the target as 0.4.6 did; nothing
      // is written (05g G2).
      if (!existed || errCode(err) !== "ENOENT") throw err;
      const h = await mods.fs.open(walPath, "a", 0o600);
      await h.close();
      realWalPath = await mods.fs.realpath(walPath);
    }
  }
  const lockDir = `${realWalPath}.lock.d`;
  await mods.fs.mkdir(lockDir, { recursive: true });
  const st = await mods.fs.stat(lockDir, { bigint: true });
  const ino = BigInt(st.ino);
  const key = ino === 0n ? `path:${lockDir.toLowerCase()}` : `${String(st.dev)}:${String(ino)}`;
  return { realWalPath, lockDir, key };
}

const inProcessTails = new Map<string, Promise<void>>();

/** A file's identity, or null where the file system gives no inode number (0): then it is not compared. */
function idOf(st: { dev: bigint | number; ino: bigint | number }): { dev: bigint; ino: bigint } | null {
  const ino = BigInt(st.ino);
  return ino === 0n ? null : { dev: BigInt(st.dev), ino };
}

/**
 * Runs `fn` while holding the cross-process lock of the WAL at `walPath`.
 *  - Calls in the same process queue FIFO without a time limit (as 0.4.6's digest mutex did).
 *  - Waiting for another process is limited to `diskWaitMs` (default 5 s); then `WalLockError` is thrown.
 *  - Taking the same lock again from inside `fn` throws `WAL_LOCK_REENTRANT` immediately.
 *  - The lock is always released when `fn` settles.
 */
export async function withWalLock<T>(
  walPath: string,
  fn: (ctx: WalLockContext) => Promise<T>,
  options?: WalLockOptions,
): Promise<T> {
  const mods = await loadMods();
  const reentrant = () => {
    const err = new WalLockError(
      "WAL_LOCK_REENTRANT",
      "A paid call tried to take the payment lock it is already inside (for example from a payment adapter); no payment was signed.",
    );
    recordSdkDiagnostic("wal_lock_refused", err); // 05z K9
    return err;
  };
  // Found without touching the disk first, so a removed lock directory is not re-created and taken again
  // from inside the call that holds it (05g G1).
  if (await currentWalLock(walPath)) throw reentrant();
  const { realWalPath, lockDir, key } = await resolveWalLockPaths(walPath);
  // 05r J5: realpath does not join hard links. Two hard-linked paths of one file would get two lock folders and
  // two holders at once, so a WAL with more than one link is never used to pay.
  const links = Number((await mods.fs.stat(realWalPath)).nlink);
  if (links > 1) {
    const err = new WalLockError(
      "WAL_LOCK_HARD_LINKED",
      `The WAL file ${realWalPath} has ${links} hard links, so another path could take a second payment lock for it; no payment was signed. Keep one path to the WAL and do not hard-link it.`,
    );
    recordSdkDiagnostic("wal_lock_refused", err);
    throw err;
  }
  const held = mods.als.getStore();
  if (held?.has(key)) throw reentrant();
  const diskWaitMs =
    typeof options?.diskWaitMs === "number" && options.diskWaitMs >= 0 ? options.diskWaitMs : DEFAULT_DISK_WAIT_MS;

  const prev = inProcessTails.get(key) ?? Promise.resolve();
  let releaseQueue!: () => void;
  const gate = new Promise<void>((r) => {
    releaseQueue = r;
  });
  const tail = prev.then(() => gate);
  inProcessTails.set(key, tail);
  await prev;
  try {
    let gen: number;
    try {
      gen = await acquireDisk(mods, realWalPath, lockDir, diskWaitMs);
    } catch (err) {
      recordSdkDiagnostic(
        err instanceof WalLockError && err.code === "WAL_LOCK_RELEASE_STUCK" ? "wal_lock_release_stuck" : "wal_lock_refused",
        err,
      );
      throw err;
    }
    const lost = (message: string) => {
      const err = new WalLockError("WAL_LOCK_LOST", message);
      recordSdkDiagnostic("wal_lock_lost", err); // 05z K9
      return err;
    };
    // 05z K7: the WAL file this lock is about, by identity. Its entry must be the file itself (never a link),
    // and every open inside the lock must find the same file there.
    let walId: { dev: bigint; ino: bigint } | null;
    let linksNow: bigint;
    try {
      const st = await mods.fs.lstat(realWalPath, { bigint: true });
      if (st.isSymbolicLink()) throw new Error("the WAL path is a link now");
      walId = idOf(st);
      linksNow = BigInt(st.nlink);
    } catch (err) {
      await releaseDisk(mods, lockDir, gen);
      throw lost(
        `The WAL file ${realWalPath} is no longer the file the payment lock was taken for (${errCode(err) ?? "replaced"}); nothing was written or sent.`,
      );
    }
    // 05zzp P9-2: the hard links are looked at again inside the lock (a link made while this call waited would let
    // another path take a second lock). Thrown here, outside the catch above, so that it stays WAL_LOCK_HARD_LINKED.
    if (linksNow > 1n) {
      await releaseDisk(mods, lockDir, gen);
      const err = new WalLockError(
        "WAL_LOCK_HARD_LINKED",
        `The WAL file ${realWalPath} has ${linksNow} hard links, so another path could take a second payment lock for it; no payment was signed. Keep one path to the WAL and do not hard-link it.`,
      );
      recordSdkDiagnostic("wal_lock_refused", err);
      throw err;
    }
    const ctx: WalLockContext = {
      walPath: mods.path.resolve(walPath), // 05l H2: absolute, so a relative path and a later chdir never mix two WALs
      realWalPath,
      gen,
      isHeld: () => isHeldOnDisk(mods, lockDir, gen),
      assertHeld: async () => {
        if (!(await isHeldOnDisk(mods, lockDir, gen))) {
          throw lost("The payment lock was lost; nothing more is written or sent.");
        }
      },
      assertSameWal: (st) => {
        const id = idOf(st);
        if (walId && id && (id.dev !== walId.dev || id.ino !== walId.ino)) {
          throw lost(
            `The WAL file ${realWalPath} was replaced while the payment lock was held; nothing more is written or sent.`,
          );
        }
      },
      walReplaced: (st) => {
        walId = idOf(st);
      },
    };
    const nextHeld = new Map(held ?? []);
    nextHeld.set(key, ctx);
    try {
      return await mods.als.run(nextHeld, () => fn(ctx));
    } finally {
      await releaseDisk(mods, lockDir, gen);
    }
  } finally {
    releaseQueue();
    if (inProcessTails.get(key) === tail) inProcessTails.delete(key);
  }
}

/** 05zx B1: starts loading this module's Node modules (once). Opens nothing; never rejects (a later use retries). */
export function preloadWalLock(): Promise<void> {
  return loadMods().then(
    () => undefined,
    () => undefined,
  );
}

/**
 * 05zx B1: true only when it is known, without waiting, that the current async call chain holds no payment lock
 * of any WAL: the modules are loaded and the chain's lock store is empty. False when it holds one, or when the
 * modules are not loaded yet (nothing is known then): the caller takes the path that waits (`currentWalLock`).
 */
export function holdsNoWalLockNow(): boolean {
  if (!modsLoaded) loadWalLockModulesNow();
  if (!modsLoaded) return false;
  const held = modsLoaded.als.getStore();
  return !held || held.size === 0;
}

/**
 * 05zzk P2: whether the current async call chain holds the payment lock of the WAL at `absWalPath`, known without
 * waiting: false (it holds no lock of that WAL), true (it holds it), or null (not known now: the modules are not
 * loaded, or the WAL's real path cannot be read). A lock of ANOTHER WAL held by the chain does not make it null:
 * the locks held are compared by the absolute path, then by `realOf(absWalPath)` (the WAL's real path, read
 * synchronously; undefined when the file does not exist, which no held lock can be about, since taking the lock
 * creates the file).
 */
export function holdsLockOfNow(absWalPath: string, realOf: () => string | undefined | null): boolean | null {
  if (!modsLoaded) loadWalLockModulesNow();
  if (!modsLoaded) return null;
  const held = modsLoaded.als.getStore();
  if (!held || held.size === 0) return false;
  for (const ctx of held.values()) if (ctx.walPath === absWalPath) return true;
  const real = realOf();
  if (real === null) return null;
  if (real === undefined) return false;
  for (const ctx of held.values()) if (ctx.realWalPath === real) return true;
  return false;
}

/**
 * The lock of the WAL at `walPath` if the CURRENT async call chain holds it (it runs inside `withWalLock`
 * for that WAL), else null. The store uses it so that reads and writes made inside a paid call use that call's
 * lock and the real file it was taken on.
 * It creates nothing on disk (05g G1): first the same absolute path (05l H2), then the real path of `walPath` against the
 * real path each held lock was taken on. If the lock directory was removed meanwhile, the lock found here
 * still fails `assertHeld()` with WAL_LOCK_LOST, so nothing is written.
 */
export async function currentWalLock(walPath: string): Promise<WalLockContext | null> {
  const mods = await loadMods();
  const held = mods.als.getStore();
  if (!held || held.size === 0) return null;
  const absolute = mods.path.resolve(walPath);
  for (const ctx of held.values()) if (ctx.walPath === absolute) return ctx;
  let real: string;
  try {
    real = await mods.fs.realpath(walPath);
  } catch {
    return null;
  }
  for (const ctx of held.values()) if (ctx.realWalPath === real) return ctx;
  return null;
}

/** Test hook: whether a Windows liveness pipe is currently held open by this process. */
export function hasWalLockPipe(): boolean {
  return pipeServer !== null;
}
