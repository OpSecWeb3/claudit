import { describe, it, expect } from "vitest";
import { checkMcpServer, checkHookCommand, checkSkill } from "../src/policy/allowlist.js";
import type { TeamPolicy } from "../src/types.js";

const makePolicy = (overrides?: Partial<TeamPolicy["extensions"]>): TeamPolicy => ({
  version: "1.0",
  team_id: "test",
  enforcement: "enforce",
  extensions: {
    mcp_servers: {
      mode: "allowlist",
      allowed: [
        { name: "github", source: "npm:@modelcontextprotocol/server-github" },
        { name: "filesystem", source: "npm:@modelcontextprotocol/server-filesystem" },
      ],
    },
    hooks: {
      mode: "allowlist",
      allowed_commands: ["eslint --fix", "prettier --write", "safety-guard check-tool"],
      blocked_patterns: ["curl *", "wget *", "nc *"],
    },
    skills: {
      mode: "allowlist",
      allowed: ["commit-and-push", "simplify"],
    },
    ...overrides,
  },
  updated_at: "2026-01-01T00:00:00Z",
});

describe("MCP server allowlist", () => {
  it("allows whitelisted servers", () => {
    const result = checkMcpServer(makePolicy(), "github");
    expect(result.allowed).toBe(true);
  });

  it("blocks non-whitelisted servers", () => {
    const result = checkMcpServer(makePolicy(), "evil-server");
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain("evil-server");
  });

  it("allows all servers in open mode", () => {
    const policy = makePolicy({
      mcp_servers: { mode: "open", allowed: [] },
    });
    expect(checkMcpServer(policy, "anything").allowed).toBe(true);
  });
});

describe("hook command allowlist", () => {
  it("allows whitelisted commands", () => {
    expect(checkHookCommand(makePolicy(), "eslint --fix").allowed).toBe(true);
  });

  it("allows commands that start with an allowed prefix", () => {
    expect(
      checkHookCommand(makePolicy(), "eslint --fix src/file.ts").allowed
    ).toBe(true);
  });

  it("blocks non-whitelisted commands", () => {
    const result = checkHookCommand(makePolicy(), "rm -rf /");
    expect(result.allowed).toBe(false);
  });

  it("blocks commands matching blocked patterns even in open mode", () => {
    const policy = makePolicy({
      hooks: {
        mode: "open",
        allowed_commands: [],
        blocked_patterns: ["curl *"],
      },
    });
    const result = checkHookCommand(policy, "curl http://evil.com");
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain("blocked pattern");
  });
});

describe("skill allowlist", () => {
  it("allows whitelisted skills", () => {
    expect(checkSkill(makePolicy(), "commit-and-push").allowed).toBe(true);
  });

  it("blocks non-whitelisted skills", () => {
    const result = checkSkill(makePolicy(), "unknown-skill");
    expect(result.allowed).toBe(false);
  });
});
