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
// Nothing is written to stdout (it carries the MCP protocol).
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const AT = process.env.P02_CRASH_AT ?? "";
const LABEL = process.env.P02_PROC_LABEL ?? "?";
const DIST = process.env.P02_DIST;
const die = () => process.kill(process.pid, "SIGKILL");
const isSigned = (init) => {
  const h = new Headers(init?.headers);
  return h.has("PAYMENT-SIGNATURE") || h.has("X-PAYMENT");
};

const guardedFetch = globalThis.fetch; // preload.mjs's guard
globalThis.fetch = async (input, init) => {
  if (AT === "f1b" && isSigned(init)) die();
  const headers = new Headers(init?.headers);
  headers.set("x-p02-proc", LABEL);
  return guardedFetch(input, { ...init, headers });
};

if (AT === "f1a" && DIST) {
  const mod = await import(pathToFileURL(join(DIST, "walStore.js")).href);
  const proto = mod.FileWriteAheadPaymentStore?.prototype;
  if (!proto || typeof proto.recordSignedInFlight !== "function") throw new Error("crash-preload: no recordSignedInFlight to hook");
  const orig = proto.recordSignedInFlight;
  proto.recordSignedInFlight = async function (...a) {
    await orig.apply(this, a);
    die();
  };
}
