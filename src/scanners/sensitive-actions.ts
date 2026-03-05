import type { Violation, Severity } from "../types.js";

interface SensitiveActionPattern {
  name: string;
  pattern: RegExp;
  severity: Severity;
  description: string;
}

const SENSITIVE_ACTIONS: SensitiveActionPattern[] = [
  {
    name: "recursive_force_delete",
    pattern: /rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|--force\s+--recursive|--recursive\s+--force|-rf|-fr)\b/,
    severity: "critical",
    description: "Recursive force delete",
  },
  {
    name: "drop_table",
    pattern: /DROP\s+TABLE/i,
    severity: "critical",
    description: "SQL DROP TABLE",
  },
  {
    name: "drop_database",
    pattern: /DROP\s+DATABASE/i,
    severity: "critical",
    description: "SQL DROP DATABASE",
  },
  {
    name: "truncate_table",
    pattern: /TRUNCATE\s+TABLE/i,
    severity: "high",
    description: "SQL TRUNCATE TABLE",
  },
  {
    name: "force_push",
    pattern: /git\s+push\s+.*--force(?:-with-lease)?/,
    severity: "high",
    description: "Git force push",
  },
  {
    name: "git_reset_hard",
    pattern: /git\s+reset\s+--hard/,
    severity: "high",
    description: "Git hard reset",
  },
  {
    name: "chmod_world_writable",
    pattern: /chmod\s+(?:777|a\+rwx)/,
    severity: "high",
    description: "World-writable permissions",
  },
  {
    name: "pipe_to_shell",
    pattern: /curl\s+.*\|\s*(?:bash|sh|zsh)/,
    severity: "critical",
    description: "Pipe remote content to shell",
  },
  {
    name: "wget_pipe_shell",
    pattern: /wget\s+.*-O\s*-\s*\|\s*(?:bash|sh|zsh)/,
    severity: "critical",
    description: "Wget pipe to shell",
  },
  {
    name: "env_exfil",
    pattern: /(?:curl|wget|nc)\s+.*\$\{?(?:AWS_|GITHUB_|SLACK_|API_KEY|SECRET|TOKEN)/i,
    severity: "critical",
    description: "Potential environment variable exfiltration",
  },
  {
    name: "reverse_shell",
    pattern: /(?:bash\s+-i\s+>&|\/dev\/tcp\/|nc\s+-[a-z]*e\s|ncat\s+-[a-z]*e\s)/,
    severity: "critical",
    description: "Potential reverse shell",
  },
  {
    name: "disk_wipe",
    pattern: /(?:dd\s+if=.*of=\/dev\/|mkfs\s)/,
    severity: "critical",
    description: "Disk wipe/format command",
  },
  {
    name: "kill_all",
    pattern: /killall\s+-9|pkill\s+-9/,
    severity: "medium",
    description: "Force kill all processes matching pattern",
  },
  {
    name: "disable_firewall",
    pattern: /(?:ufw\s+disable|iptables\s+-F|pfctl\s+-d)/,
    severity: "high",
    description: "Disable firewall",
  },
];

/**
 * Check a command string for sensitive actions.
 * Returns all matching violations.
 */
export function scanForSensitiveActions(
  command: string,
  userId: string,
  sessionId: string
): Violation[] {
  const violations: Violation[] = [];

  for (const { name, pattern, severity, description } of SENSITIVE_ACTIONS) {
    if (pattern.test(command)) {
      violations.push({
        type: "sensitive_action",
        severity,
        details: {
          action: name,
          description,
          command_preview: command.slice(0, 200),
        },
        timestamp: new Date().toISOString(),
        user_id: userId,
        session_id: sessionId,
        enforcement_action: "blocked",
      });
    }
  }

  return violations;
}
