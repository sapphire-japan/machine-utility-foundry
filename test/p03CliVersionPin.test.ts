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
 * The CLI is run in this process (its command is read from process.argv when the module is loaded), with stdout
 * caught: what it prints holds a key made for that one run, which is not shown and not used.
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

describe("P0-3 (build-32): the config `new-wallet` prints", () => {
  it("starts the bridge as this package at this very version (npx -y foundry-x402@<version> mcp)", async () => {
    const text = await printedBy("new-wallet");
    const block = /\n(\{\n[\s\S]*?\n\})\n-{20,}\n/.exec(text);
    expect(block, "a JSON block in what was printed").not.toBeNull();
    const server = JSON.parse(block![1]!).mcpServers["foundry-x402"];
    expect(PKG.name).toBe("foundry-x402");
    expect(PKG.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect({ command: server.command, args: server.args }).toEqual({ command: "npx", args: ["-y", `foundry-x402@${PKG.version}`, "mcp"] });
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
