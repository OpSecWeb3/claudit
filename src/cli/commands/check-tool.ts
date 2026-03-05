import { loadConfig } from "../../config.js";
import { handleHook } from "../../hooks/handler.js";
import type { HookInput } from "../../types.js";

interface CheckToolOptions {
  tool?: string;
}

/**
 * PreToolUse hook handler.
 * Reads hook JSON from stdin, checks policy, and either:
 * - Exits 0 (allow)
 * - Writes to stderr and exits 2 (block)
 */
export async function checkToolCommand(opts: CheckToolOptions): Promise<void> {
  try {
    const stdinData = await readStdin();
    const hookData = JSON.parse(stdinData);

    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: opts.tool || hookData.tool_name,
      tool_input: hookData.tool_input,
    };

    const config = loadConfig();
    const result = await handleHook(config, input);

    if (result.action === "block") {
      process.stderr.write(result.message || "Blocked by safety-guard");
      process.exit(2);
    }

    if (result.action === "warn" && result.message) {
      // Warnings go to stderr but don't block (exit 0)
      process.stderr.write(`[safety-guard] ${result.message}\n`);
    }

    process.exit(0);
  } catch (err) {
    // If we fail to run the check, fail open (allow) but log the error
    process.stderr.write(
      `[safety-guard] Error in check-tool: ${err instanceof Error ? err.message : String(err)}\n`
    );
    process.exit(0);
  }
}

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const timeout = setTimeout(() => {
      resolve("{}");
    }, 1000);

    process.stdin.on("data", (chunk) => {
      chunks.push(chunk);
    });

    process.stdin.on("end", () => {
      clearTimeout(timeout);
      resolve(Buffer.concat(chunks).toString("utf-8"));
    });

    process.stdin.on("error", (err) => {
      clearTimeout(timeout);
      reject(err);
    });

    // If stdin is a TTY (not piped), resolve immediately
    if (process.stdin.isTTY) {
      clearTimeout(timeout);
      resolve("{}");
    }
  });
}
