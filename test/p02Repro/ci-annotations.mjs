// 05zm E: GitHub annotations for the P0-2 repro scripts, so a run's key numbers and failed checks can be read from
// the public check-runs annotations without signing in. Only when GITHUB_ACTIONS is "true"; nothing otherwise.
//  - notice(title, lines): one ::notice (the key numbers of a run).
//  - withCiAnnotations(test, title): wraps node:test's `test` so that, if any test of the file fails (its body
//    throws, or it fails otherwise, e.g. a timeout), ONE ::error line is written at exit with every failure.
// At most 2 annotations per step from these scripts (one notice, one error). Lines are joined with %0A.
// Nothing key-shaped is written: every run of 40 or more hex digits (keys, nonces, digests, addresses) is cut to
// its first 8 digits and "…".
import { writeSync } from "node:fs";

const ON = process.env.GITHUB_ACTIONS === "true";
const MAX_BODY = 3500;

export const redact = (s) => String(s).replace(/(0x)?[0-9a-fA-F]{40,}/g, (m) => `${m.slice(0, m.startsWith("0x") ? 10 : 8)}…`);
const escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
const line = (kind, title, body) => {
  let text = redact(body);
  if (text.length > MAX_BODY) text = `${text.slice(0, MAX_BODY)}\n… (cut)`;
  return `::${kind} title=${escProp(redact(title))}::${escData(text)}\n`;
};
// Written with writeSync to fd 1: also works from an exit handler, where an asynchronous stdout may lose it.
const emit = (kind, title, body) => {
  if (ON) writeSync(1, `\n${line(kind, title, body)}`);
};

/** One ::notice with the key numbers of a run (lines joined with %0A). */
export function notice(title, lines) {
  emit("notice", title, Array.isArray(lines) ? lines.join("\n") : lines);
}

/** For the local check of this file: the line that would be written, whatever GITHUB_ACTIONS says. */
export const formatForTest = line;

let failures = null;
/**
 * node:test's `test`, wrapped: a failing test body is recorded (and still fails the test). At exit, if anything of
 * the file failed (also a timeout or a failure outside a body: the exit code says so), one ::error is written.
 * `title` may be a function (read at exit, e.g. to add the seed).
 */
export function withCiAnnotations(test, title) {
  if (!failures) {
    failures = [];
    process.on("exit", (code) => {
      const failed = failures.length > 0 || (code ?? process.exitCode ?? 0) !== 0;
      if (!failed) return;
      const head = typeof title === "function" ? title() : title;
      const body = failures.length ? failures.join("\n") : `the run failed (exit code ${code ?? process.exitCode}) outside a test body, e.g. a timeout`;
      emit("error", head, body);
    });
  }
  return (name, ...rest) => {
    const fn = rest.pop();
    const wrapped = async (...a) => {
      try {
        return await fn(...a);
      } catch (err) {
        failures.push(`${name}: ${String(err?.message ?? err).split("\n")[0]}`);
        throw err;
      }
    };
    return test(name, ...rest, wrapped);
  };
}
