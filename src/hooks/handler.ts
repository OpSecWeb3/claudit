import type { HookInput, SafetyGuardConfig, TeamPolicy, Violation, EnforcementMode } from "../types.js";
import { loadPolicy } from "../policy/index.js";
import { checkMcpServer, checkSkill, buildBlockedViolation } from "../policy/index.js";
import { scanForCredentials } from "../scanners/credentials.js";
import { scanForSensitiveActions } from "../scanners/sensitive-actions.js";
import { reportViolations } from "../reporter.js";

export interface HookResult {
  action: "allow" | "block" | "warn";
  message?: string;
  violations: Violation[];
}

/**
 * Main entry point: evaluate a hook event against the team policy.
 * Returns an action (allow/block/warn) and any violations found.
 */
export async function handleHook(
  config: SafetyGuardConfig,
  input: HookInput
): Promise<HookResult> {
  const policy = await loadPolicy(config);
  const enforcement = config.enforcement_override ?? policy.enforcement;
  const userId = config.user_id;
  const sessionId = process.env.CLAUDE_SESSION_ID || "unknown";

  const allViolations: Violation[] = [];
  const scanPolicy = policy.credential_scan;

  if (input.hook_type === "PreToolUse" && input.tool_name) {
    // 1. Extension allowlist checks
    const extensionViolations = checkExtensionAllowlist(
      policy, input.tool_name, userId, sessionId
    );
    allViolations.push(...extensionViolations);

    // 2. Credential scan on tool input
    if (input.tool_input) {
      const inputStr = JSON.stringify(input.tool_input);
      const credViolations = scanForCredentials(inputStr, userId, sessionId, scanPolicy);
      allViolations.push(...credViolations);
    }

    // 3. Sensitive action scan on Bash commands
    if (input.tool_name === "Bash" && input.tool_input?.command) {
      const command = String(input.tool_input.command);
      const actionViolations = scanForSensitiveActions(command, userId, sessionId);
      allViolations.push(...actionViolations);
    }
  }

  if (input.hook_type === "PostToolUse" && input.tool_output) {
    // Scan tool output for leaked credentials
    const credViolations = scanForCredentials(input.tool_output, userId, sessionId, scanPolicy);
    allViolations.push(...credViolations);
  }

  if (input.hook_type === "UserPromptSubmit" && input.user_prompt) {
    // Scan user input for pasted credentials
    const credViolations = scanForCredentials(input.user_prompt, userId, sessionId, scanPolicy);
    allViolations.push(...credViolations);
  }

  // Apply enforcement mode to each violation
  for (const v of allViolations) {
    v.enforcement_action = enforcementToAction(enforcement, v);
  }

  // Report to central API (fire-and-forget)
  if (allViolations.length > 0) {
    reportViolations(config, allViolations, {
      tool_name: input.tool_name,
      hook_type: input.hook_type,
    }).catch(() => {}); // swallow — reporting should never block
  }

  // Determine final result
  return buildResult(allViolations, enforcement);
}

// --- Internal ---

function checkExtensionAllowlist(
  policy: TeamPolicy,
  toolName: string,
  userId: string,
  sessionId: string
): Violation[] {
  const violations: Violation[] = [];

  // MCP server tools are prefixed with "mcp__"
  if (toolName.startsWith("mcp__")) {
    const serverName = toolName.split("__")[1];
    const check = checkMcpServer(policy, serverName);
    if (!check.allowed) {
      violations.push(
        buildBlockedViolation("mcp_servers", serverName, check.reason!, userId, sessionId)
      );
    }
  }

  // Skill invocations via the Skill tool
  if (toolName === "Skill") {
    // The skill name would be in tool_input — handled by caller if needed
  }

  return violations;
}

function enforcementToAction(
  mode: EnforcementMode,
  violation: Violation
): Violation["enforcement_action"] {
  switch (mode) {
    case "enforce":
      return "blocked";
    case "warn":
      return "warned";
    case "audit-only":
      return "logged";
  }
}

function buildResult(
  violations: Violation[],
  enforcement: EnforcementMode
): HookResult {
  if (violations.length === 0) {
    return { action: "allow", violations: [] };
  }

  const hasBlocked = violations.some((v) => v.enforcement_action === "blocked");
  const hasWarned = violations.some((v) => v.enforcement_action === "warned");

  const messages = violations.map((v) => {
    const prefix =
      v.enforcement_action === "blocked" ? "BLOCKED" :
      v.enforcement_action === "warned" ? "WARNING" : "AUDIT";
    const detail = v.details.description || v.details.reason || v.details.pattern_name || v.type;
    return `[${prefix}] ${v.type}: ${detail}`;
  });

  if (hasBlocked) {
    return {
      action: "block",
      message: messages.join("\n"),
      violations,
    };
  }

  if (hasWarned) {
    return {
      action: "warn",
      message: messages.join("\n"),
      violations,
    };
  }

  return {
    action: "allow",
    message: messages.join("\n"),
    violations,
  };
}
