import * as fs from "node:fs";
import * as path from "node:path";
import { loadConfig, configExists } from "../../config.js";
import { loadPolicy } from "../../policy/loader.js";

export async function statusCommand(): Promise<void> {
  console.log("=== safety-guard status ===\n");

  // Config
  if (!configExists()) {
    console.log("Config: NOT INITIALIZED");
    console.log('Run "safety-guard init --team <id> --api-key <key>" to set up.\n');
    return;
  }

  try {
    const config = loadConfig();
    console.log(`Team:        ${config.team_id}`);
    console.log(`User:        ${config.user_id}`);
    console.log(`API URL:     ${config.api_url}`);
    console.log(`Cache TTL:   ${config.policy_cache_ttl_seconds}s`);
    if (config.enforcement_override) {
      console.log(`Enforcement: ${config.enforcement_override} (local override)`);
    }
    console.log();

    // Policy
    const policy = await loadPolicy(config);
    console.log(`Policy version:  ${policy.version}`);
    console.log(`Enforcement:     ${policy.enforcement}`);
    console.log(`Last updated:    ${policy.updated_at}`);
    console.log();

    // Extension summary
    const { extensions } = policy;
    console.log("Extension policies:");
    console.log(`  MCP servers:  mode=${extensions.mcp_servers.mode}, ${extensions.mcp_servers.allowed.length} allowed`);
    console.log(`  Hooks:        mode=${extensions.hooks.mode}, ${extensions.hooks.allowed_commands.length} allowed, ${extensions.hooks.blocked_patterns.length} blocked patterns`);
    console.log(`  Skills:       mode=${extensions.skills.mode}, ${extensions.skills.allowed.length} allowed`);
    console.log();

    // Recent violations
    const homeDir = process.env.HOME || process.env.USERPROFILE || "/tmp";
    const logFile = path.join(homeDir, ".claude", "safety-guard", "logs", "violations.jsonl");
    if (fs.existsSync(logFile)) {
      const lines = fs.readFileSync(logFile, "utf-8").trim().split("\n");
      const recent = lines.slice(-5);
      console.log(`Recent violations (${lines.length} total, showing last ${recent.length}):`);
      for (const line of recent) {
        try {
          const v = JSON.parse(line);
          console.log(`  [${v.timestamp}] ${v.type} (${v.severity}) - ${v.enforcement_action}`);
        } catch {
          // skip malformed lines
        }
      }
    } else {
      console.log("No violations logged locally.");
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  }
}
