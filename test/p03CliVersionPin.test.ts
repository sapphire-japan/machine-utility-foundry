/**
 * P0-3, build-32 (0.4.8): the MCP config that `foundry-x402 new-wallet` prints names the version it was printed by.
 *
 * Up to 0.4.7 it printed `npx -y foundry-x402 mcp`, with no version: a client set up from it runs whatever copy
 * `npx` has cached, which can be one of the versions the security notice is about. The README's config has named
 * the version since 0.4.7; this holds the printed one to the same, and to package.json, so that a release that
 * raises the version cannot leave the old number here.
 *
 * The CLI is run in this process (its command is read from process.argv when the module is loaded), with stdout
 * caught: what it prints holds a key made for that one run, which is not shown and not used.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";

const HERE = dirname(fileURLToPath(import.meta.url));
const PKG = JSON.parse(readFileSync(join(HERE, "..", "packages", "x402-safe-fetch", "package.json"), "utf8")) as { name: string; version: string };

describe("P0-3 (build-32): the config `new-wallet` prints", () => {
  it("starts the bridge as this package at this very version (npx -y foundry-x402@<version> mcp)", async () => {
    const argv = process.argv;
    const printed: string[] = [];
    const write = vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => (printed.push(String(chunk)), true));
    try {
      process.argv = [argv[0]!, "foundry-x402", "new-wallet"];
      await import("../packages/x402-safe-fetch/src/cli.js");
    } finally {
      process.argv = argv;
      write.mockRestore();
    }
    const text = printed.join("");
    const block = /\n(\{\n[\s\S]*?\n\})\n-{20,}\n/.exec(text);
    expect(block, "a JSON block in what was printed").not.toBeNull();
    const server = JSON.parse(block![1]!).mcpServers["foundry-x402"];
    expect(PKG.name).toBe("foundry-x402");
    expect(PKG.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect({ command: server.command, args: server.args }).toEqual({ command: "npx", args: ["-y", `foundry-x402@${PKG.version}`, "mcp"] });
  });
});
