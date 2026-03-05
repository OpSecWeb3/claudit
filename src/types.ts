// --- Policy types ---

export type EnforcementMode = "enforce" | "warn" | "audit-only";

export interface AllowedMcpServer {
  name: string;
  source: string;
  sha256?: string;
}

export interface ExtensionPolicy {
  mcp_servers: {
    mode: "allowlist" | "blocklist" | "open";
    allowed: AllowedMcpServer[];
  };
  hooks: {
    mode: "allowlist" | "blocklist" | "open";
    allowed_commands: string[];
    blocked_patterns: string[];
  };
  skills: {
    mode: "allowlist" | "blocklist" | "open";
    allowed: string[];
  };
}

export interface CredentialScanPolicy {
  /** Env var prefixes that bypass credential scanning (e.g. ["SAFE_", "PUBLIC_"]) */
  safe_env_prefixes: string[];
}

export interface TeamPolicy {
  version: string;
  team_id: string;
  enforcement: EnforcementMode;
  extensions: ExtensionPolicy;
  credential_scan?: CredentialScanPolicy;
  updated_at: string;
}

// --- Violation types ---

export type ViolationType =
  | "blocked_extension"
  | "credential_detected"
  | "sensitive_action";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Violation {
  id?: string;
  type: ViolationType;
  severity: Severity;
  details: Record<string, unknown>;
  timestamp: string;
  user_id: string;
  session_id: string;
  enforcement_action: "blocked" | "warned" | "logged";
}

// --- Hook input types (what Claude Code passes to hooks) ---

export interface HookInput {
  hook_type: "PreToolUse" | "PostToolUse" | "UserPromptSubmit";
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  user_prompt?: string;
  tool_output?: string;
}

// --- Config types ---

export interface SafetyGuardConfig {
  team_id: string;
  api_url: string;
  api_key: string;
  user_id: string;
  enforcement_override?: EnforcementMode;
  policy_cache_ttl_seconds: number;
}

// --- API types ---

export interface ViolationReport {
  violations: Violation[];
  context: {
    tool_name?: string;
    hook_type: string;
  };
}
