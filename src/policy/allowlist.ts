import type { TeamPolicy, Violation } from "../types.js";

type ExtensionType = "mcp_servers" | "hooks" | "skills";

export interface AllowlistCheckResult {
  allowed: boolean;
  reason?: string;
}

/**
 * Check if an MCP server is in the allowlist.
 */
export function checkMcpServer(
  policy: TeamPolicy,
  serverName: string
): AllowlistCheckResult {
  return checkAllowlist(policy, "mcp_servers", serverName, (entry) => {
    if (typeof entry === "object" && entry !== null && "name" in entry) {
      return (entry as { name: string }).name === serverName;
    }
    return entry === serverName;
  });
}

/**
 * Check if a hook command is in the allowlist.
 * Also checks against blocked patterns.
 */
export function checkHookCommand(
  policy: TeamPolicy,
  command: string
): AllowlistCheckResult {
  const hookPolicy = policy.extensions.hooks;

  // Check blocked patterns first (these always apply)
  for (const blocked of hookPolicy.blocked_patterns) {
    const regex = globToRegex(blocked);
    if (regex.test(command)) {
      return {
        allowed: false,
        reason: `Hook command matches blocked pattern: ${blocked}`,
      };
    }
  }

  if (hookPolicy.mode === "open") {
    return { allowed: true };
  }

  // For allowlist mode, check if command starts with an allowed command
  const isAllowed = hookPolicy.allowed_commands.some(
    (allowed) => command === allowed || command.startsWith(allowed + " ")
  );

  if (!isAllowed) {
    return {
      allowed: false,
      reason: `Hook command "${truncate(command, 80)}" is not in the team allowlist`,
    };
  }

  return { allowed: true };
}

/**
 * Check if a skill is in the allowlist.
 */
export function checkSkill(
  policy: TeamPolicy,
  skillName: string
): AllowlistCheckResult {
  return checkAllowlist(policy, "skills", skillName, (entry) => entry === skillName);
}

/**
 * Build a violation from a failed allowlist check.
 */
export function buildBlockedViolation(
  extensionType: ExtensionType,
  identifier: string,
  reason: string,
  userId: string,
  sessionId: string
): Violation {
  return {
    type: "blocked_extension",
    severity: "high",
    details: {
      extension_type: extensionType,
      identifier,
      reason,
    },
    timestamp: new Date().toISOString(),
    user_id: userId,
    session_id: sessionId,
    enforcement_action: "blocked",
  };
}

// --- Internal helpers ---

function checkAllowlist(
  policy: TeamPolicy,
  type: ExtensionType,
  identifier: string,
  matcher: (entry: unknown) => boolean
): AllowlistCheckResult {
  const section = policy.extensions[type];
  if (section.mode === "open") {
    return { allowed: true };
  }

  const list = "allowed" in section ? section.allowed : [];
  const found = list.some(matcher);

  if (section.mode === "allowlist" && !found) {
    return {
      allowed: false,
      reason: `${type}:"${identifier}" is not in the team allowlist`,
    };
  }

  if (section.mode === "blocklist" && found) {
    return {
      allowed: false,
      reason: `${type}:"${identifier}" is explicitly blocked`,
    };
  }

  return { allowed: true };
}

function globToRegex(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`);
}

function truncate(str: string, max: number): string {
  return str.length > max ? str.slice(0, max) + "..." : str;
}
