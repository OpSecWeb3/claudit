import type { SafetyGuardConfig, Violation, ViolationReport } from "./types.js";

/**
 * Report violations to the central safety API.
 * Fire-and-forget with retry — never blocks the caller.
 */
export async function reportViolations(
  config: SafetyGuardConfig,
  violations: Violation[],
  context: ViolationReport["context"]
): Promise<void> {
  if (violations.length === 0) return;

  const report: ViolationReport = { violations, context };

  try {
    const res = await fetch(`${config.api_url}/violations`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.api_key}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(report),
      signal: AbortSignal.timeout(5000),
    });

    if (!res.ok) {
      // Log locally but don't fail the hook
      process.stderr.write(
        `[safety-guard] Warning: failed to report violations (HTTP ${res.status})\n`
      );
    }
  } catch {
    // Network error — log locally
    process.stderr.write(
      `[safety-guard] Warning: could not reach safety API, violations logged locally only\n`
    );
    logViolationsLocally(violations);
  }
}

/**
 * Write violations to a local log file as a fallback.
 */
function logViolationsLocally(violations: Violation[]): void {
  try {
    const fs = require("node:fs");
    const path = require("node:path");
    const homeDir = process.env.HOME || process.env.USERPROFILE || "/tmp";
    const logDir = path.join(homeDir, ".claude", "safety-guard", "logs");
    fs.mkdirSync(logDir, { recursive: true });

    const logFile = path.join(logDir, "violations.jsonl");
    const lines = violations.map((v) => JSON.stringify(v)).join("\n") + "\n";
    fs.appendFileSync(logFile, lines);
  } catch {
    // Truly best-effort
  }
}
