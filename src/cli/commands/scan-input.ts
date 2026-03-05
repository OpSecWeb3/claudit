import { loadConfig } from "../../config.js";
import { handleHook } from "../../hooks/handler.js";
import type { HookInput } from "../../types.js";

/**
 * UserPromptSubmit hook handler.
 * Scans user input for pasted credentials.
 */
export async function scanInputCommand(): Promise<void> {
  try {
    const stdinData = await readStdin();
    const hookData = JSON.parse(stdinData);

    const input: HookInput = {
      hook_type: "UserPromptSubmit",
      user_prompt: hookData.user_prompt || hookData.prompt || stdinData,
    };

    const config = loadConfig();
    const result = await handleHook(config, input);

    if (result.action === "block") {
      process.stderr.write(result.message || "Blocked: credential detected in input");
      process.exit(2);
    }

    if (result.action === "warn" && result.message) {
      process.stderr.write(`[safety-guard] ${result.message}\n`);
    }

    process.exit(0);
  } catch (err) {
    process.stderr.write(
      `[safety-guard] Error in scan-input: ${err instanceof Error ? err.message : String(err)}\n`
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
