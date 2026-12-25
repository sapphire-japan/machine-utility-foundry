#!/usr/bin/env node
import { generateRandomEvmWallet } from "./evmSigner.js";
import { FoundryLocalMcpBridge, type JsonRpcMessage } from "./mcpStdioBridge.js";
import { DEFAULT_FOUNDRY_ORIGIN, NPX_PACKAGE_SPEC } from "./types.js";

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
          // 0.4.8 (P0-3): the config names this very version, as the README's does. Without a version `npx` may
          // run an older copy it has cached. Kept equal to package.json's version by test/p03CliVersionPin.test.ts.
          args: ["-y", NPX_PACKAGE_SPEC, "mcp"],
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
    "----------------------------------------------------------------------",
    "  Pre-send fsync WAL is enabled automatically on `foundry-x402 mcp`",
    "  (override path via FOUNDRY_WAL_PATH; set 'off' or 'none' to disable).",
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
    `  npx -y ${NPX_PACKAGE_SPEC} mcp          Start local MCP stdio bridge for Claude Desktop / Cursor`,
    `  npx -y ${NPX_PACKAGE_SPEC} new-wallet   Generate a dedicated micro-wallet & print MCP config JSON`,
    "",
    "Environment Variables (for `mcp` mode):",
    "  EVM_PRIVATE_KEY      0x... private key of isolated low-balance Base Mainnet USDC wallet",
    "  MAX_PAYMENT_USD      Max USD allowed per tool call (default: 0.05)",
    "  SESSION_BUDGET_USD   Max cumulative USD spend per session (default: 1.00)",
    `  FOUNDRY_BASE_URL        Foundry origin (default: ${DEFAULT_FOUNDRY_ORIGIN})`,
    "  FOUNDRY_TRUSTED_ORIGINS Optional comma-separated additional trusted Foundry JWKS origins",
    "  FOUNDRY_WAL_PATH        JSONL fsync WAL path (default: LOCALAPPDATA / XDG_STATE_HOME / ~/.foundry-x402/wal.jsonl; 'off' or 'none' disables)",
    "",
  ];
  proc.stdout.write(lines.join("\n") + "\n");
}

const MAX_STDIO_FRAME_BYTES = 4 * 1024 * 1024;

function resolveDefaultWalPath(): string | undefined {
  const explicit = proc.env.FOUNDRY_WAL_PATH?.trim();
  if (explicit) {
    if (explicit.toLowerCase() === "off" || explicit.toLowerCase() === "none") return undefined;
    return explicit;
  }
  const baseDir =
    proc.env.LOCALAPPDATA?.trim() ||
    proc.env.XDG_STATE_HOME?.trim() ||
    proc.env.HOME?.trim() ||
    proc.env.USERPROFILE?.trim();
  if (!baseDir) return undefined;
  return `${baseDir.replace(/[\\/]+$/, "")}/.foundry-x402/wal.jsonl`;
}

function runMcpStdioServer(): void {
  const privateKeyHex = proc.env.EVM_PRIVATE_KEY ?? "";
  const maxPerCallUsd = Number(proc.env.MAX_PAYMENT_USD || "0.05");
  const sessionBudgetUsd = Number(proc.env.SESSION_BUDGET_USD || "1.00");
  const foundryOrigin = proc.env.FOUNDRY_BASE_URL || DEFAULT_FOUNDRY_ORIGIN;
  const trustedFoundryOrigins = proc.env.FOUNDRY_TRUSTED_ORIGINS
    ? proc.env.FOUNDRY_TRUSTED_ORIGINS.split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;
  const walFilePath = resolveDefaultWalPath();

  const bridge = new FoundryLocalMcpBridge({
    privateKeyHex,
    foundryOrigin,
    trustedFoundryOrigins,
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

  const toInternalErr = (id: string | number | null | undefined, err: unknown) => ({
    jsonrpc: "2.0" as const,
    id: id ?? null,
    error: {
      code: -32603,
      message: err instanceof Error ? err.message : String(err),
    },
  });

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
      void Promise.all(
        parsed.map((item) => {
          const msg = item as JsonRpcMessage;
          return bridge.handleRpcMessage(msg).catch((err: unknown) => {
            proc.stderr.write(
              `[foundry-x402 mcp] batch item error: ${err instanceof Error ? err.message : String(err)}\n`,
            );
            return msg && typeof msg === "object" && msg.id !== undefined
              ? toInternalErr(msg.id, err)
              : null;
          });
        }),
      )
        .then((results) => {
          const nonNull = results.filter((r) => r !== null);
          if (nonNull.length > 0) sendResponse(nonNull);
        })
        .catch((err: unknown) => {
          proc.stderr.write(
            `[foundry-x402 mcp] batch dispatch error: ${err instanceof Error ? err.message : String(err)}\n`,
          );
          sendResponse(toInternalErr(null, err));
        });
      return;
    }

    const singleMsg = parsed as JsonRpcMessage;
    void bridge
      .handleRpcMessage(singleMsg)
      .then((res) => {
        if (res !== null) sendResponse(res);
      })
      .catch((err: unknown) => {
        proc.stderr.write(
          `[foundry-x402 mcp] internal error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        if (singleMsg && typeof singleMsg === "object" && singleMsg.id !== undefined) {
          sendResponse(toInternalErr(singleMsg.id, err));
        }
      });
  };

  proc.stdin.setEncoding("utf8");
  proc.stdin.on("data", (chunk: string) => {
    buffer += chunk;
    if (buffer.length > MAX_STDIO_FRAME_BYTES) {
      buffer = "";
      sendResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Input frame exceeds 4 MiB limit" },
      });
      return;
    }

    while (buffer.length > 0) {
      const trimmedStart = buffer.trimStart();
      if (!trimmedStart) {
        buffer = "";
        break;
      }

      // Header-framed LSP/MCP transport when buffer does not begin with a JSON object/array.
      const looksLikeHeaderFrame =
        !trimmedStart.startsWith("{") && !trimmedStart.startsWith("[");
      if (looksLikeHeaderFrame || /^content-length:/i.test(trimmedStart)) {
        const headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd === -1) break;
        const headerBlock = buffer.slice(0, headerEnd);
        const match = /(?:^|\r\n)\s*content-length:\s*([0-9]+)\s*(?:\r\n|$)/i.exec(headerBlock);
        if (!match) {
          buffer = buffer.slice(headerEnd + 4);
          sendResponse({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Missing Content-Length header" },
          });
          continue;
        }
        useContentLengthFraming = true;
        const contentLen = Number.parseInt(match[1]!, 10);
        if (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_STDIO_FRAME_BYTES) {
          buffer = buffer.slice(headerEnd + 4);
          sendResponse({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid or oversized Content-Length frame" },
          });
          continue;
        }
        const bodyStart = headerEnd + 4;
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
