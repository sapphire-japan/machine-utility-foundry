/**
 * P0-3 (0.4.8): the key set (JWKS) that the Oracle's signatures are checked with is taken from the pinned URL itself.
 *
 * In 0.4.7 the request for it named no redirect mode (crypto.ts:163-167), so fetch followed a 3xx, and the keys of
 * whatever host the answer pointed to were taken as the pinned host's keys. Only the pinned host itself can answer
 * with that 3xx, and it could hand out other keys directly as well; read that way, this was not a way to a double
 * payment by itself. The request is made the same kind as every other request of the SDK that must not leave its host.
 *
 * RED on 0.4.7 (42ef51c): the cases marked RED.
 * Two servers on 127.0.0.1 that this test starts; nothing else is called, and no payment is made anywhere.
 */
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { getFoundryPublicJwks, signFoundryVerdictDigest } from "../src/security";
import { JwksVerdictVerifier, type FetchLike } from "../packages/x402-safe-fetch/src/index.js";

const DIGEST = "ab".repeat(32);
const PINNED_SEED = "p03 JWKS test: signing seed of the pinned host (used nowhere else)";
const OTHER_SEED = "p03 JWKS test: signing seed of the host the 3xx points to (used nowhere else)";
const BODY_OF_THE_3XX = "text-in-the-body-of-the-3xx-answer";
const JWKS_PATH = "/.well-known/jwks.json";

describe("P0-3 JWKS: the Oracle's keys are taken from the pinned URL itself, never from where a 3xx points", { timeout: 30_000 }, () => {
  const servers: Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => new Promise<void>((res) => (s.closeAllConnections(), s.close(() => res())))));
  });
  const listen = (handler: Parameters<typeof createServer>[1]) =>
    new Promise<string>((res) => {
      const s = createServer(handler);
      servers.push(s);
      s.listen(0, "127.0.0.1", () => res(`http://127.0.0.1:${(s.address() as AddressInfo).port}`));
    });

  /**
   * The pinned host, and another host with keys of its own. The pinned host answers with its keys, or with a 307 to
   * the other; the body of that 307 is a line of text, or (the third kind) the other host's key set itself.
   */
  async function world(pinnedAnswers: "its own keys" | "a 307 to the other host" | "a 307 to the other host, with that host's keys as its body") {
    const pinnedGot: string[] = [];
    const otherGot: string[] = [];
    const pinnedKeys = JSON.stringify(await getFoundryPublicJwks(PINNED_SEED));
    const otherKeys = JSON.stringify(await getFoundryPublicJwks(OTHER_SEED));
    const other = await listen((req, res) => {
      otherGot.push(req.url ?? "");
      res.writeHead(200, { "content-type": "application/json" }).end(otherKeys);
    });
    const pinned = await listen((req, res) => {
      pinnedGot.push(req.url ?? "");
      if (pinnedAnswers === "its own keys") res.writeHead(200, { "content-type": "application/json" }).end(pinnedKeys);
      else res.writeHead(307, { location: `${other}${JWKS_PATH}` }).end(pinnedAnswers === "a 307 to the other host" ? BODY_OF_THE_3XX : otherKeys);
    });
    /** A signature over DIGEST that names the pinned URL as the place of its keys, made with one of the two keys. */
    const signedWith = async (seed: string) => (await signFoundryVerdictDigest(DIGEST, pinned, seed))!;
    return { pinned, other, pinnedGot, otherGot, signedWith };
  }

  const ended = (p: Promise<boolean>) =>
    p.then(
      (ok) => ({ accepted: ok, error: undefined as Error | undefined }),
      (e: unknown) => ({ accepted: false, error: e as Error }),
    );
  /** Everything a caller can read out of the error: its own text and its causes'. */
  const allText = (e: Error | undefined) => {
    const parts: string[] = [];
    for (let c: unknown = e; c instanceof Error; c = c.cause) parts.push(`${c.name}: ${c.message}`);
    return parts.join(" <- ");
  };

  it("(RED on 0.4.7) Node's fetch: a signature made with the keys of the host a 3xx points to is not accepted, and that host is not asked", async () => {
    const w = await world("a 307 to the other host");
    const verifier = new JwksVerdictVerifier({ foundryOrigin: w.pinned });
    const r = await ended(verifier.verifyAttestation(await w.signedWith(OTHER_SEED), DIGEST));
    // The pinned host was asked for its keys: the test reached the 3xx.
    expect(w.pinnedGot).toEqual([JWKS_PATH]);
    // 0.4.7: the other host is asked, and its keys make the signature good (accepted: true).
    expect(w.otherGot, "requests the other host got").toEqual([]);
    expect(r.accepted).toBe(false);
    // It is refused with an error that names the 3xx status, and that carries nothing of the 3xx answer's body.
    expect(r.error?.message).toMatch(/^Failed to fetch Foundry JWKS \(307\)$/);
    expect(allText(r.error)).not.toContain(BODY_OF_THE_3XX);
  });

  const followsAnyway: FetchLike = (input) => fetch(input);
  const handsThe3xxBack: FetchLike = (input, init) => fetch(input, { ...init, redirect: "manual" });
  it.each([
    ["RED on 0.4.7: a rawFetch of your own that follows whatever it is asked", followsAnyway, /^Failed to fetch Foundry JWKS: .*redirect/],
    ["control: a rawFetch of your own that hands the 3xx back", handsThe3xxBack, /^Failed to fetch Foundry JWKS \(307\)$/],
  ] as const)("(%s) the keys behind the 3xx are not accepted", async (_n, rawFetch, why) => {
    const w = await world("a 307 to the other host");
    const verifier = new JwksVerdictVerifier({ foundryOrigin: w.pinned, rawFetch });
    const r = await ended(verifier.verifyAttestation(await w.signedWith(OTHER_SEED), DIGEST));
    expect(w.pinnedGot).toEqual([JWKS_PATH]);
    expect(r.accepted).toBe(false);
    expect(r.error?.message).toMatch(why);
    expect(allText(r.error)).not.toContain(BODY_OF_THE_3XX);
  });

  // build-31c. Each test above asks its verifier once, so none of them sees whether the keys of a refused answer were
  // kept. If they were (the check of res.redirected moved below the line that stores the keys), the first call would
  // still be refused, and the second would find the other host's keys stored and accept its signature.
  // The 307 here carries the other host's key set as its own body: with Node's fetch the 3xx is handed back, and it
  // is this body that would be stored if the check of the status (res.ok) moved below the line that stores the keys.
  // With a line of text as the body, that change would only fail at reading the body, and no test would see it.
  it.each([
    ["a rawFetch of your own that follows whatever it is asked", followsAnyway, /^Failed to fetch Foundry JWKS: .*redirect/],
    ["Node's fetch", undefined, /^Failed to fetch Foundry JWKS \(307\)$/],
  ] as const)("(%s) the keys of a refused answer are not kept: the same verifier, asked again, refuses again and asks the pinned host again", async (_n, rawFetch, why) => {
    const w = await world("a 307 to the other host, with that host's keys as its body");
    const verifier = new JwksVerdictVerifier({ foundryOrigin: w.pinned, ...(rawFetch ? { rawFetch } : {}) });
    const attestation = await w.signedWith(OTHER_SEED);
    for (const call of ["first", "second"]) {
      const r = await ended(verifier.verifyAttestation(attestation, DIGEST));
      expect(r.accepted, `${call} call`).toBe(false);
      expect(r.error?.message, `${call} call`).toMatch(why);
    }
    // nothing was stored after the first call: the second one asked the pinned host again
    expect(w.pinnedGot).toEqual([JWKS_PATH, JWKS_PATH]);
  });

  it("(as in 0.4.7) when the request for the keys itself fails, the caller gets that very error, not one made out of it", async () => {
    // "manual" was chosen over "error" for this: with "error", a 3xx could only be told to the caller by wrapping
    // every failure of the request, and the errors a caller sorts by (a timeout, no connection) changed shape.
    const w = await world("its own keys");
    const itsOwn = new RangeError("the caller's rawFetch failed (the test)");
    const failing: FetchLike = async () => {
      throw itsOwn;
    };
    const verifier = new JwksVerdictVerifier({ foundryOrigin: w.pinned, rawFetch: failing });
    const r = await ended(verifier.verifyAttestation(await w.signedWith(PINNED_SEED), DIGEST));
    expect(r.accepted).toBe(false);
    expect(r.error).toBe(itsOwn);
    expect(w.pinnedGot).toEqual([]);
  });

  it("(control) the pinned host's own keys: its signature is accepted, a signature made with another key is not", async () => {
    const w = await world("its own keys");
    const verifier = new JwksVerdictVerifier({ foundryOrigin: w.pinned });
    expect(await ended(verifier.verifyAttestation(await w.signedWith(PINNED_SEED), DIGEST))).toEqual({ accepted: true, error: undefined });
    expect(await ended(verifier.verifyAttestation(await w.signedWith(OTHER_SEED), DIGEST))).toEqual({ accepted: false, error: undefined });
    expect(w.otherGot).toEqual([]);
  });
});
