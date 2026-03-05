import * as fs from "node:fs";
import * as path from "node:path";
import type { SafetyGuardConfig } from "./types.js";

const CONFIG_FILENAME = "safety-guard.json";

function getConfigDir(): string {
  const homeDir = process.env.HOME || process.env.USERPROFILE || "/tmp";
  return path.join(homeDir, ".claude", "safety-guard");
}

function getConfigPath(): string {
  return path.join(getConfigDir(), CONFIG_FILENAME);
}

export function loadConfig(): SafetyGuardConfig {
  const configPath = getConfigPath();

  // Also check project-local config
  const localPath = path.join(process.cwd(), ".claude", CONFIG_FILENAME);

  for (const candidate of [localPath, configPath]) {
    if (fs.existsSync(candidate)) {
      const raw = fs.readFileSync(candidate, "utf-8");
      return JSON.parse(raw) as SafetyGuardConfig;
    }
  }

  // Fall back to env vars
  const config: SafetyGuardConfig = {
    team_id: requireEnv("SAFETY_GUARD_TEAM_ID"),
    api_url: process.env.SAFETY_GUARD_API_URL || "http://localhost:3700",
    api_key: requireEnv("SAFETY_GUARD_API_KEY"),
    user_id:
      process.env.SAFETY_GUARD_USER_ID ||
      process.env.USER ||
      process.env.USERNAME ||
      "unknown",
    policy_cache_ttl_seconds: Number(
      process.env.SAFETY_GUARD_CACHE_TTL || "3600"
    ),
  };

  return config;
}

export function saveConfig(config: SafetyGuardConfig): void {
  const dir = getConfigDir();
  fs.mkdirSync(dir, { recursive: true });
  const configPath = getConfigPath();
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2));
}

export function configExists(): boolean {
  const configPath = getConfigPath();
  const localPath = path.join(process.cwd(), ".claude", CONFIG_FILENAME);
  return fs.existsSync(configPath) || fs.existsSync(localPath);
}

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(
      `Missing required environment variable: ${name}. Run "safety-guard init" first.`
    );
  }
  return value;
}
