import * as fs from "node:fs";
import * as path from "node:path";
import { saveConfig } from "../../config.js";
import type { SafetyGuardConfig, EnforcementMode } from "../../types.js";

interface InitOptions {
  team: string;
  apiKey: string;
  apiUrl: string;
  enforcement?: string;
}

export async function initCommand(opts: InitOptions): Promise<void> {
  const userId =
    process.env.USER || process.env.USERNAME || "unknown";

  const config: SafetyGuardConfig = {
    team_id: opts.team,
    api_url: opts.apiUrl,
    api_key: opts.apiKey,
    user_id: userId,
    enforcement_override: opts.enforcement as EnforcementMode | undefined,
    policy_cache_ttl_seconds: 3600,
  };

  // 1. Save config
  saveConfig(config);
  console.log(`[safety-guard] Config saved for team "${opts.team}", user "${userId}"`);

  // 2. Install hooks into .claude/settings.json
  installHooks();

  // 3. Fetch initial policy
  try {
    const { refreshPolicy } = await import("../../policy/loader.js");
    await refreshPolicy(config);
    console.log("[safety-guard] Policy fetched and cached");
  } catch {
    console.log("[safety-guard] Warning: could not fetch policy from API. Will use local policy if available.");
  }

  console.log("[safety-guard] Initialization complete. Safety hooks are active.");
}

function installHooks(): void {
  const homeDir = process.env.HOME || process.env.USERPROFILE || "/tmp";
  const settingsPath = path.join(homeDir, ".claude", "settings.json");

  let settings: Record<string, unknown> = {};
  if (fs.existsSync(settingsPath)) {
    try {
      settings = JSON.parse(fs.readFileSync(settingsPath, "utf-8"));
    } catch {
      console.log("[safety-guard] Warning: could not parse existing settings.json, creating new one");
    }
  }

  const hooks = (settings.hooks ?? {}) as Record<string, unknown[]>;

  // Define our hook entries
  const safetyHooks = {
    PreToolUse: [
      {
        matcher: "*",
        command: "safety-guard check-tool",
      },
    ],
    PostToolUse: [
      {
        matcher: "Bash",
        command: "safety-guard audit-output",
      },
    ],
    UserPromptSubmit: [
      {
        command: "safety-guard scan-input",
      },
    ],
  };

  // Merge: add our hooks without removing existing ones
  for (const [hookType, entries] of Object.entries(safetyHooks)) {
    const existing = (hooks[hookType] ?? []) as Array<Record<string, unknown>>;

    for (const entry of entries) {
      const alreadyExists = existing.some(
        (e) => e.command === entry.command
      );
      if (!alreadyExists) {
        existing.push(entry);
      }
    }

    hooks[hookType] = existing;
  }

  settings.hooks = hooks;

  // Write back
  const dir = path.dirname(settingsPath);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2));
  console.log(`[safety-guard] Hooks installed in ${settingsPath}`);
}
