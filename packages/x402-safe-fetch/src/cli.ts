#!/usr/bin/env node
import { generateRandomEvmWallet } from "./evmSigner.js";
import { FoundryLocalMcpBridge, type JsonRpcMessage } from "./mcpStdioBridge.js";
import { DEFAULT_FOUNDRY_ORIGIN } from "./types.js";

interface MinimalNodeProcess {
  argv: string[];
  env: Record<string, string | undefined>;
  stdin: {
    setEncoding(enc: string): void;
    on(event: "data", listener: (chunk: string) => void): void;
    on(event: "end", listener: () => void): void;
    resume(): void;
  };
  stdout: { write(data: string): boolean };
  stderr: { write(data: string): boolean };
  exit(code: number): never;
}

const proc = (globalThis as unknown as { process: MinimalNodeProcess }).process;

function printNewWalletGuide(): void {
  const wallet = generateRandomEvmWallet();
  const configSnippet = JSON.stringify(
    {
      mcpServers: {
        "foundry-x402": {
          command: "npx",
          args: ["-y", "foundry-x402", "mcp"],
          env: {
            EVM_PRIVATE_KEY: wallet.privateKey,
            MAX_PAYMENT_USD: "0.05",
            SESSION_BUDGET_USD: "1.00",
          },
        },
      },
    },
    null,
    2,
  );

  const lines = [
    "",
    "======================================================================",
    "  DEDICATED AI AGENT x402 MICRO-WALLET (NOT SAVED TO DISK)",
    "======================================================================",
    `  Wallet Address (Base Mainnet) : ${wallet.address}`,
    `  Private Key (copy to config)  : ${wallet.privateKey}`,
    "----------------------------------------------------------------------",
    "  1. Send $1.00 - $3.00 USDC on Base Mainnet to the Address above",
    "     (0 ETH gas needed — EIP-3009 settlement is gas-sponsored).",
    "  2. Paste the block below into Claude Desktop (`claude_desktop_config.json`)",
    "     or Cursor (`.cursor/mcp.json`):",
    "",
    configSnippet,
    "======================================================================",
    "",
  ];
  proc.stdout.write(lines.join("\n") + "\n");
}

function printHelp(): void {
  const lines = [
    "foundry-x402 — Safe x402 Fetch SDK & Local Auto-Paying MCP Bridge",
    "",
    "Commands:",
    "  npx -y foundry-x402 mcp          Start local MCP stdio bridge for Claude Desktop / Cursor",
    "  npx -y foundry-x402 new-wallet   Generate a dedicated micro-wallet & print MCP config JSON",
    "",
    "Environment Variables (for `mcp` mode):",
    "  EVM_PRIVATE_KEY      0x... private key of isolated low-balance Base Mainnet USDC wallet",
    "  MAX_PAYMENT_USD      Max USD allowed per tool call (default: 0.05)",
    "  SESSION_BUDGET_USD   Max cumulative USD spend per session (default: 1.00)",
    `  FOUNDRY_BASE_URL     Foundry origin (default: ${DEFAULT_FOUNDRY_ORIGIN})`,
    "  FOUNDRY_WAL_PATH     Optional JSONL fsync WAL path for SIGNED_IN_FLIGHT / OUTCOME_UNKNOWN recovery",
    "",
  ];
  proc.stdout.write(lines.join("\n") + "\n");
}

function runMcpStdioServer(): void {
  const privateKeyHex =
    proc.env.EVM_PRIVATE_KEY || proc.env.FOUNDRY_PRIVATE_KEY || proc.env.CANARY_PRIVATE_KEY || "";
  const maxPerCallUsd = Number(proc.env.MAX_PAYMENT_USD || "0.05");
  const sessionBudgetUsd = Number(proc.env.SESSION_BUDGET_USD || "1.00");
  const foundryOrigin = proc.env.FOUNDRY_BASE_URL || DEFAULT_FOUNDRY_ORIGIN;
  const walFilePath = proc.env.FOUNDRY_WAL_PATH?.trim() || undefined;

  const bridge = new FoundryLocalMcpBridge({
    privateKeyHex,
    foundryOrigin,
    walFilePath,
    maxPerCallUsd: Number.isFinite(maxPerCallUsd) && maxPerCallUsd > 0 ? maxPerCallUsd : 0.05,
    sessionBudgetUsd:
      Number.isFinite(sessionBudgetUsd) && sessionBudgetUsd > 0 ? sessionBudgetUsd : 1.0,
  });

  let buffer = "";
  let useContentLengthFraming = false;

  const sendResponse = (payload: unknown): void => {
    const serialized = JSON.stringify(payload);
    if (useContentLengthFraming) {
      const byteLen = new TextEncoder().encode(serialized).byteLength;
      proc.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${serialized}`);
    } else {
      proc.stdout.write(`${serialized}\n`);
    }
  };

  const dispatchParsed = (rawJson: string): void => {
    const trimmed = rawJson.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      sendResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }

    if (Array.isArray(parsed)) {
      void Promise.all(parsed.map((item) => bridge.handleRpcMessage(item as JsonRpcMessage))).then(
        (results) => {
          const nonNull = results.filter((r) => r !== null);
          if (nonNull.length > 0) sendResponse(nonNull);
        },
      );
      return;
    }

    void bridge
      .handleRpcMessage(parsed as JsonRpcMessage)
      .then((res) => {
        if (res !== null) sendResponse(res);
      })
      .catch((err: unknown) => {
        proc.stderr.write(
          `[foundry-x402 mcp] internal error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
      });
  };

  proc.stdin.setEncoding("utf8");
  proc.stdin.on("data", (chunk: string) => {
    buffer += chunk;

    while (buffer.length > 0) {
      if (buffer.startsWith("Content-Length:")) {
        useContentLengthFraming = true;
        const headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd === -1) break;
        const headerBlock = buffer.slice(0, headerEnd);
        const match = /Content-Length:\s*([0-9]+)/i.exec(headerBlock);
        if (!match) {
          buffer = buffer.slice(headerEnd + 4);
          continue;
        }
        const contentLen = Number.parseInt(match[1]!, 10);
        const bodyStart = headerEnd + 4;
        // Slice safely by UTF-8 byte length
        const remainingBytes = new TextEncoder().encode(buffer.slice(bodyStart));
        if (remainingBytes.byteLength < contentLen) break;
        const bodyJson = new TextDecoder().decode(remainingBytes.subarray(0, contentLen));
        const tailJson = new TextDecoder().decode(remainingBytes.subarray(contentLen));
        buffer = tailJson;
        dispatchParsed(bodyJson);
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) break;
        const line = buffer.slice(0, nlIdx);
        buffer = buffer.slice(nlIdx + 1);
        dispatchParsed(line);
      }
    }
  });
  proc.stdin.resume();
}

const cmd = (proc.argv[2] ?? "mcp").trim().toLowerCase();
if (cmd === "new-wallet" || cmd === "--new-wallet") {
  printNewWalletGuide();
} else if (cmd === "--help" || cmd === "-h" || cmd === "help") {
  printHelp();
} else if (cmd === "mcp" || cmd === "--mcp") {
  runMcpStdioServer();
} else {
  printHelp();
  proc.exit(1);
}
