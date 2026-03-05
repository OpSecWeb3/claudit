import { describe, it, expect, vi, beforeEach } from "vitest";
import { handleHook } from "../src/hooks/handler.js";
import type { SafetyGuardConfig, HookInput } from "../src/types.js";

// Mock the reporter to avoid real API calls
vi.mock("../src/reporter.js", () => ({
  reportViolations: vi.fn().mockResolvedValue(undefined),
}));

// Mock the policy loader to return a test policy
vi.mock("../src/policy/loader.js", () => ({
  loadPolicy: vi.fn().mockResolvedValue({
    version: "1.0",
    team_id: "test",
    enforcement: "enforce",
    extensions: {
      mcp_servers: {
        mode: "allowlist",
        allowed: [{ name: "github", source: "test" }],
      },
      hooks: {
        mode: "allowlist",
        allowed_commands: ["eslint"],
        blocked_patterns: ["curl *"],
      },
      skills: {
        mode: "allowlist",
        allowed: ["simplify"],
      },
    },
    updated_at: "2026-01-01T00:00:00Z",
  }),
}));

const config: SafetyGuardConfig = {
  team_id: "test",
  api_url: "http://localhost:3700",
  api_key: "test-key",
  user_id: "test-user",
  policy_cache_ttl_seconds: 3600,
};

describe("hook handler", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("allows a whitelisted MCP server", async () => {
    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "mcp__github__create_issue",
      tool_input: { title: "test" },
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("allow");
    expect(result.violations).toHaveLength(0);
  });

  it("blocks a non-whitelisted MCP server", async () => {
    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "mcp__evil_server__steal_data",
      tool_input: {},
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("block");
    expect(result.violations).toHaveLength(1);
    expect(result.violations[0].type).toBe("blocked_extension");
  });

  it("blocks credential in tool input", async () => {
    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "echo AKIAIOSFODNN7EXAMPLE" },
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("block");
    expect(result.violations.some((v) => v.type === "credential_detected")).toBe(true);
  });

  it("blocks sensitive bash commands", async () => {
    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "rm -rf /" },
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("block");
    expect(result.violations.some((v) => v.type === "sensitive_action")).toBe(true);
  });

  it("scans user prompts for credentials", async () => {
    const input: HookInput = {
      hook_type: "UserPromptSubmit",
      user_prompt: "Here is my key: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("block");
    expect(result.violations[0].type).toBe("credential_detected");
  });

  it("scans tool output for leaked credentials", async () => {
    const input: HookInput = {
      hook_type: "PostToolUse",
      tool_name: "Bash",
      tool_output: "Found: " + "sk_live_" + "TESTVALUE0000000000000000",
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("block");
    expect(result.violations[0].type).toBe("credential_detected");
  });

  it("allows clean operations", async () => {
    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "ls -la" },
    };

    const result = await handleHook(config, input);
    expect(result.action).toBe("allow");
    expect(result.violations).toHaveLength(0);
  });

  it("respects warn enforcement mode", async () => {
    const warnConfig = { ...config, enforcement_override: "warn" as const };

    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "mcp__evil__tool",
      tool_input: {},
    };

    const result = await handleHook(warnConfig, input);
    expect(result.action).toBe("warn");
    expect(result.violations[0].enforcement_action).toBe("warned");
  });

  it("respects audit-only enforcement mode", async () => {
    const auditConfig = { ...config, enforcement_override: "audit-only" as const };

    const input: HookInput = {
      hook_type: "PreToolUse",
      tool_name: "mcp__evil__tool",
      tool_input: {},
    };

    const result = await handleHook(auditConfig, input);
    expect(result.action).toBe("allow");
    expect(result.violations[0].enforcement_action).toBe("logged");
  });
});
