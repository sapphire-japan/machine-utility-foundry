// Preload for crash-exactly-once.repro.mjs (05zd / 05ze decision 4), loaded AFTER preload.mjs (which keeps every
// request on 127.0.0.1). Test code only; the SDK is not changed.
//  1. Tags each request with this process's label (header x-p02-proc), so the fake payee knows who sent it.
//  2. P02_CRASH_AT=f1a: the process kills itself (SIGKILL; TerminateProcess on Windows) right after its
//     SIGNED_IN_FLIGHT record is durable (recordSignedInFlight resolved = written and fsynced), still INSIDE the
//     payment lock, before the signed request is sent.
//     P02_CRASH_AT=f1b: it kills itself right before the signed request is sent, AFTER the payment lock was
//     released (the paid section has returned; the next thing the SDK does is the send).
//  (f2, after the payee has the payment and before the answer, is done by the test itself: the payee does not
//  answer and the test kills the process.)
//  3. (05zj D) What the killed process was about to do, written synchronously to P02_CRASH_OUT right before it
//     dies: f1b the signed request it was about to send (URL, body, PAYMENT-SIGNATURE); f1a the record it had just
//     made durable (no request is built yet at f1a). And, in every process, the records of its FIRST read of the
//     WAL (walView: the arrival copy of its first paid call) are sent to the test over IPC: what a restarted
//     process reads back.
//  4. (05zzd) On request, warms this process's lock identity on another WAL (see below).
// Nothing is written to stdout (it carries the MCP protocol).
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const AT = process.env.P02_CRASH_AT ?? "";
const LABEL = process.env.P02_PROC_LABEL ?? "?";
const DIST = process.env.P02_DIST;
const OUT = process.env.P02_CRASH_OUT;
const die = () => process.kill(process.pid, "SIGKILL");
const note = (o) => {
  if (OUT) writeFileSync(OUT, JSON.stringify({ at: AT, label: LABEL, ...o }));
};
const signatureOf = (init) => {
  const h = new Headers(init?.headers);
  return h.get("PAYMENT-SIGNATURE") ?? h.get("X-PAYMENT");
};

const guardedFetch = globalThis.fetch; // preload.mjs's guard
globalThis.fetch = async (input, init) => {
  const sig = signatureOf(init);
  if (AT === "f1b" && sig) {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    note({ aboutToSend: { url, method: init?.method ?? "GET", body: typeof init?.body === "string" ? init.body : null, signature: sig } });
    die();
  }
  const headers = new Headers(init?.headers);
  headers.set("x-p02-proc", LABEL);
  return guardedFetch(input, { ...init, headers });
};

if (DIST) {
  const mod = await import(pathToFileURL(join(DIST, "walStore.js")).href);
  const proto = mod.FileWriteAheadPaymentStore?.prototype;
  if (AT === "f1a") {
    if (!proto || typeof proto.recordSignedInFlight !== "function") throw new Error("crash-preload: no recordSignedInFlight to hook");
    const orig = proto.recordSignedInFlight;
    proto.recordSignedInFlight = async function (...a) {
      await orig.apply(this, a);
      note({ recorded: a[0] });
      die();
    };
  }
  // 4. (05zzd, Gemini) Warm-up on request ({t:"warmLock", walPath}): takes and gives back the payment lock of ANOTHER
  // WAL once (an empty locked function), so this process has read its own identity (Windows: reg.exe; macOS: sysctl
  // and ps), which it keeps for its life, before the test sends it the shared WAL's first paid call. Two processes
  // just started and called at once could otherwise spend part of the 5 s lock wait reading it on a slow runner.
  // Nothing of the shared WAL or its lock is touched.
  process.on("message", async (m) => {
    if (m?.t !== "warmLock") return;
    const t0 = Date.now();
    try {
      const { withWalLock } = await import(pathToFileURL(join(DIST, "walLock.js")).href);
      await withWalLock(m.walPath, async () => {});
      process.send?.({ t: "warmed", label: LABEL, ms: Date.now() - t0 });
    } catch (e) {
      process.send?.({ t: "warmed", label: LABEL, ms: Date.now() - t0, error: String(e?.message ?? e).slice(0, 200) });
    }
  });
  if (proto && typeof proto.walView === "function") {
    const origView = proto.walView;
    let sent = false;
    proto.walView = async function (...a) {
      const view = await origView.apply(this, a);
      if (!sent) {
        sent = true;
        process.send?.({ t: "firstWalView", label: LABEL, records: view.records });
      }
      return view;
    };
  }
}
