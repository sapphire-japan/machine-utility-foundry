/**
 * P0-3, build-32 (0.4.8): the MCP config that `foundry-x402 new-wallet` prints names the version it was printed by.
 *
 * Up to 0.4.7 it printed `npx -y foundry-x402 mcp`, with no version: a client set up from it runs whatever copy
 * `npx` has cached, which can be one of the versions the security notice is about. The README's config has named
 * the version since 0.4.7; this holds the printed one to the same, and to package.json, so that a release that
 * raises the version cannot leave the old number here.
 *
 * build-33 (relay 49, 1.6): the same for every command the package tells a user to run. The config was pinned, but
 * the commands that lead to it were not (`--help`, the error of a missing key, the bridge's `howToFix` and
 * `setupCommand`): on a machine where `npx` has an older copy cached, `npx -y foundry-x402 new-wallet` runs that
 * older `new-wallet`, which prints a config without a version (the outside review of bee9beb, 4-2 and 7-6).
 *
 * build-33 (relay 49, section 2, B4 and B5): `--new-wallet` is the same command, and the config carries the key of
 * the wallet it names.
 *
 * Relay 52: the same for the commands the two READMEs give to copy (the lines inside their fenced blocks that run
 * this package with `npx`). The READMEs tell the reader to name the version, and the package's own commands do;
 * the README's `new-wallet` line did not. Held to package.json, so that a release that raises the version and leaves
 * a README command behind fails here. Text outside the fenced blocks is not looked at.
 *
 * The CLI is run in this process (its command is read from process.argv when the module is loaded), with stdout
 * caught: what it prints holds a key made for that one run. That key is never shown: where a test looks at it, it
 * says yes or no, so that a failure prints no key either. One test derives its address from it, in this process;
 * nothing else is done with it.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { FoundryLocalMcpBridge, createBaseUsdcPaymentAdapter } from "../packages/x402-safe-fetch/src/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const PKG = JSON.parse(readFileSync(join(HERE, "..", "packages", "x402-safe-fetch", "package.json"), "utf8")) as { name: string; version: string };
const NEW_WALLET = `npx -y foundry-x402@${PKG.version} new-wallet`;

/** What the CLI prints when it is started with these arguments (the module is loaded anew each time). */
async function printedBy(...args: string[]): Promise<string> {
  const argv = process.argv;
  const printed: string[] = [];
  const write = vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => (printed.push(String(chunk)), true));
  try {
    process.argv = [argv[0]!, "foundry-x402", ...args];
    vi.resetModules();
    await import("../packages/x402-safe-fetch/src/cli.js");
  } finally {
    process.argv = argv;
    write.mockRestore();
  }
  return printed.join("");
}

/** A bridge with no key, and no network: nothing in these tests may be sent anywhere. */
const bridgeWithoutKey = () =>
  new FoundryLocalMcpBridge({
    foundryOrigin: "https://foundry.example.test",
    privateKeyHex: "",
    rawFetch: async (input) => {
      throw new Error(`the test has no network (${String(input)})`);
    },
    dnsLookup: async () => ["93.184.216.34"],
  });
const tool = async (b: FoundryLocalMcpBridge, name: string, args: Record<string, unknown>) => {
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } })) as any;
  return { isError: r.result.isError === true, ...r.result.structuredContent } as Record<string, any>;
};

/** The `foundry-x402` server of the JSON block in what `new-wallet` printed. (No error here carries the text: it holds the key.) */
function configIn(text: string): { command: unknown; args: unknown; env: Record<string, unknown> } {
  const block = /\n(\{\n[\s\S]*?\n\})\n-{20,}\n/.exec(text);
  if (!block) throw new Error("no JSON block in what was printed");
  let parsed: any;
  try {
    parsed = JSON.parse(block[1]!);
  } catch {
    throw new Error("the printed block is not JSON");
  }
  return parsed.mcpServers["foundry-x402"];
}

describe("P0-3 (build-32): the config `new-wallet` prints", () => {
  // build-33 (relay 49, B4): under both names of the command.
  it.each(["new-wallet", "--new-wallet"])("(%s) starts the bridge as this package at this very version (npx -y foundry-x402@<version> mcp)", async (command) => {
    const server = configIn(await printedBy(command));
    expect(PKG.name).toBe("foundry-x402");
    expect(PKG.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect({ command: server.command, args: server.args }).toEqual({ command: "npx", args: ["-y", `foundry-x402@${PKG.version}`, "mcp"] });
  });

  // build-33 (relay 49, B5): the rest of the config. A config with the version in it and anything else in the key's
  // place starts a bridge that cannot pay.
  it("carries the key of the wallet it names, and the two limits", async () => {
    const text = await printedBy("new-wallet");
    const env = configIn(text).env;
    const key = env.EVM_PRIVATE_KEY;
    const address = /Wallet Address \(Base Mainnet\) : (0x[0-9a-fA-F]{40})\n/.exec(text)?.[1]?.toLowerCase();
    const shownKey = /Private Key \(copy to config\)  : (\S+)\n/.exec(text)?.[1];
    const isKey = typeof key === "string" && /^0x[0-9a-fA-F]{64}$/.test(key);
    expect(isKey, "env.EVM_PRIVATE_KEY is 0x and 64 hex digits").toBe(true);
    expect(key === shownKey, "it is the key printed above the config").toBe(true);
    expect(isKey && createBaseUsdcPaymentAdapter(key as string).address.toLowerCase() === address, "it is the key of the address printed above the config").toBe(true);
    expect(Object.keys(env).sort()).toEqual(["EVM_PRIVATE_KEY", "MAX_PAYMENT_USD", "SESSION_BUDGET_USD"]);
    expect({ perCall: env.MAX_PAYMENT_USD, session: env.SESSION_BUDGET_USD }).toEqual({ perCall: "0.05", session: "1.00" });
  });
});

describe("P0-3 build-33 (1.6): every command the package tells a user to run names this very version", () => {
  it("--help: both commands", async () => {
    const commands = (await printedBy("--help")).split("\n").filter((line) => line.includes("npx "));
    expect(commands.map((line) => line.trim().split(/\s{2,}/)[0])).toEqual([`npx -y foundry-x402@${PKG.version} mcp`, NEW_WALLET]);
  });

  it("the error of a payment adapter that was given no key", () => {
    expect(() => createBaseUsdcPaymentAdapter("")).toThrow(`\`${NEW_WALLET}\``);
  });

  it("the bridge without a key: foundry_wallet_status names the command (setupCommand)", async () => {
    const status = await tool(bridgeWithoutKey(), "foundry_wallet_status", {});
    expect(status.walletConfigured).toBe(false);
    expect(status.setupCommand).toBe(NEW_WALLET);
  });

  it("the bridge without a key: a paid request is refused with the command in its first step (howToFix)", async () => {
    const refused = await tool(bridgeWithoutKey(), "safe_x402_request", { url: "https://payee.example.test/paid" });
    expect(refused.isError).toBe(true);
    expect(refused.howToFix[0]).toContain(`\`${NEW_WALLET}\``);
  });
});

/** The lines inside a README's fenced blocks that run this package with `npx` (`npx`, its flags, then the package). */
function npxCommandsIn(readme: string): { at: string; words: string[] }[] {
  const found: { at: string; words: string[] }[] = [];
  let fenced = false;
  readFileSync(join(HERE, "..", readme), "utf8")
    .split(/\r?\n/)
    .forEach((line, i) => {
      if (line.trimStart().startsWith("```")) fenced = !fenced;
      else if (fenced && /^\s*npx\s+(?:-\S+\s+)*foundry-x402(?![\w-])/.test(line)) found.push({ at: `${readme}:${i + 1}`, words: line.trim().split(/\s+/) });
    });
  return found;
}

describe("P0-3 (relay 52): the commands the two READMEs give to copy name this very version", () => {
  it.each(["README.md", "packages/x402-safe-fetch/README.md"])("%s: every `npx` command of this package inside a fenced block starts `npx -y foundry-x402@<version>`", (readme) => {
    const commands = npxCommandsIn(readme);
    // A README with no such line would make this test look at nothing.
    expect(commands.length).toBeGreaterThan(0);
    const unpinned = commands.filter((c) => c.words.slice(0, 3).join(" ") !== `npx -y foundry-x402@${PKG.version}`);
    expect(unpinned.map((c) => `${c.at}: ${c.words.join(" ")}`)).toEqual([]);
  });
});

// Relay 53: the same for the MCP Registry entry (server.json). A version of an entry cannot be changed once it is
// published, and the description of EVM_PRIVATE_KEY in it names the `new-wallet` command. Every `npx` command of this
// package anywhere in server.json is held to the version the entry itself installs (packages[0].version), so that a
// release that raises that version and leaves a command behind fails here. (This comment stands here, not in the
// header, so that the lines of the tests above keep their numbers.)
describe("P0-3 (relay 53): the commands inside the MCP Registry entry (server.json) name the version the entry installs", () => {
  it("every `npx` command of this package in server.json is `npx -y foundry-x402@<packages[0].version>`", () => {
    const text = readFileSync(join(HERE, "..", "server.json"), "utf8");
    const entry = JSON.parse(text) as { packages: { identifier: string; version: string }[] };
    expect(entry.packages[0]!.identifier).toBe(PKG.name);
    const pinned = `npx -y foundry-x402@${entry.packages[0]!.version}`;
    // `npx`, its flags, the package, and the version when one follows it; wherever in a line it stands.
    const commands = text
      .split(/\r?\n/)
      .flatMap((line, i) => [...line.matchAll(/npx\s+(?:-\S+\s+)*foundry-x402(?![\w-])(?:@\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)?/g)].map((m) => ({ at: `server.json:${i + 1}`, command: m[0] })));
    // An entry with no such command would make this test look at nothing.
    expect(commands.length).toBeGreaterThan(0);
    expect(commands.filter((c) => c.command !== pinned).map((c) => `${c.at}: ${c.command}`)).toEqual([]);
  });
});
