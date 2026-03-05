#!/usr/bin/env node

import { Command } from "commander";
import { initCommand } from "./commands/init.js";
import { checkToolCommand } from "./commands/check-tool.js";
import { scanInputCommand } from "./commands/scan-input.js";
import { auditOutputCommand } from "./commands/audit-output.js";
import { statusCommand } from "./commands/status.js";

const program = new Command();

program
  .name("safety-guard")
  .description("Safety abstraction for Claude Code extensions")
  .version("0.1.0");

program
  .command("init")
  .description("Initialize safety-guard for the current user/team")
  .requiredOption("--team <team_id>", "Team identifier")
  .requiredOption("--api-key <key>", "API key for the central safety API")
  .option("--api-url <url>", "Safety API base URL", "http://localhost:3700")
  .option("--enforcement <mode>", "Enforcement mode override", undefined)
  .action(initCommand);

program
  .command("check-tool")
  .description("Pre-tool-use hook: check extension allowlist, scan for creds/sensitive actions")
  .option("--tool <name>", "Tool name (also read from stdin)")
  .action(checkToolCommand);

program
  .command("scan-input")
  .description("User prompt hook: scan user input for pasted credentials")
  .action(scanInputCommand);

program
  .command("audit-output")
  .description("Post-tool-use hook: scan tool output for leaked credentials")
  .action(auditOutputCommand);

program
  .command("status")
  .description("Show current config, policy, and recent violations")
  .action(statusCommand);

program.parse();
