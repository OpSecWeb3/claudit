import { loadConfig } from "../../config.js";
import { handleHook } from "../../hooks/handler.js";
import type { HookInput } from "../../types.js";

/**
 * PostToolUse hook handler.
 * Scans tool output for leaked credentials.
 */
export async function auditOutputCommand(): Promise<void> {
  try {
    const stdinData = await readStdin();
    const hookData = JSON.parse(stdinData);

    const input: HookInput = {
      hook_type: "PostToolUse",
      tool_name: hookData.tool_name,
      tool_output: hookData.tool_output || hookData.stdout || "",
    };

    const config = loadConfig();
    const result = await handleHook(config, input);

    if (result.action === "block") {
      process.stderr.write(result.message || "Blocked: credential detected in output");
      process.exit(2);
    }

    if (result.action === "warn" && result.message) {
      process.stderr.write(`[safety-guard] ${result.message}\n`);
    }

    process.exit(0);
  } catch (err) {
    process.stderr.write(
      `[safety-guard] Error in audit-output: ${err instanceof Error ? err.message : String(err)}\n`
    );
    process.exit(0);
  }
}

function readStdin(): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    const timeout = setTimeout(() => resolve("{}"), 1000);

    process.stdin.on("data", (chunk) => chunks.push(chunk));
    process.stdin.on("end", () => {
      clearTimeout(timeout);
      resolve(Buffer.concat(chunks).toString("utf-8"));
    });
    process.stdin.on("error", () => {
      clearTimeout(timeout);
      resolve("{}");
    });

    if (process.stdin.isTTY) {
      clearTimeout(timeout);
      resolve("{}");
    }
  });
}
