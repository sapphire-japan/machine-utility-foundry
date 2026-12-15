// Preload for stress-kill.repro.mjs, loaded AFTER preload.mjs (which keeps every request on 127.0.0.1).
//  1. Tags each request to the test's own server with this process's label (header x-p02-proc), so the test
//     can tell which process made which call.
//  2. Holds about 1 in 3 signed payments for 400 ms before sending them. The attempt is already durable in
//     the WAL then, so a kill in that time leaves a record whose payment never left: the case a later RPC check
//     must resolve as not settled. Only WHEN changes, not what is sent.
// Nothing is written to stdout.
const LOCAL = process.env.P02_LOCAL_ORIGIN;
const LABEL = process.env.P02_PROC_LABEL ?? "?";
const inner = globalThis.fetch;

globalThis.fetch = async (input, init) => {
  const href = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  if (LOCAL && new URL(href).origin === new URL(LOCAL).origin && !(input instanceof Request)) {
    const headers = new Headers(init?.headers);
    headers.set("x-p02-proc", LABEL);
    if (headers.has("payment-signature") && Math.random() < 1 / 3) await new Promise((r) => setTimeout(r, 400));
    return inner(input, { ...init, headers });
  }
  return inner(input, init);
};
