import * as fs from "node:fs";
import * as path from "node:path";
import type { TeamPolicy, SafetyGuardConfig } from "../types.js";

const DEFAULT_POLICY: TeamPolicy = {
  version: "1.0",
  team_id: "default",
  enforcement: "audit-only",
  extensions: {
    mcp_servers: { mode: "open", allowed: [] },
    hooks: { mode: "open", allowed_commands: [], blocked_patterns: [] },
    skills: { mode: "open", allowed: [] },
  },
  updated_at: new Date().toISOString(),
};

interface CachedPolicy {
  policy: TeamPolicy;
  fetched_at: number;
}

let memoryCache: CachedPolicy | null = null;

function getCachePath(config: SafetyGuardConfig): string {
  const homeDir = process.env.HOME || process.env.USERPROFILE || "/tmp";
  return path.join(homeDir, ".claude", "safety-guard", "policy-cache.json");
}

/**
 * Load the team policy, using a layered cache:
 * 1. In-memory (fastest, TTL-based)
 * 2. Disk cache (survives restarts)
 * 3. Remote API (source of truth)
 * 4. Default permissive policy (offline fallback)
 */
export async function loadPolicy(config: SafetyGuardConfig): Promise<TeamPolicy> {
  // 1. Check in-memory cache
  if (memoryCache && !isCacheExpired(memoryCache, config.policy_cache_ttl_seconds)) {
    return memoryCache.policy;
  }

  // 2. Try disk cache
  const diskPolicy = loadFromDisk(config);
  if (diskPolicy && !isCacheExpired(diskPolicy, config.policy_cache_ttl_seconds)) {
    memoryCache = diskPolicy;
    return diskPolicy.policy;
  }

  // 3. Try remote API
  try {
    const remote = await fetchFromApi(config);
    const cached: CachedPolicy = { policy: remote, fetched_at: Date.now() };
    memoryCache = cached;
    saveToDisk(config, cached);
    return remote;
  } catch (err) {
    // 4. Fall back to stale disk cache if available
    if (diskPolicy) {
      memoryCache = diskPolicy;
      return diskPolicy.policy;
    }

    // 5. Fall back to local policy file if it exists
    const localPolicy = loadLocalPolicyFile();
    if (localPolicy) {
      const cached: CachedPolicy = { policy: localPolicy, fetched_at: Date.now() };
      memoryCache = cached;
      return localPolicy;
    }

    // 6. Ultimate fallback: default permissive policy
    return DEFAULT_POLICY;
  }
}

/**
 * Force refresh the policy from the remote API.
 */
export async function refreshPolicy(config: SafetyGuardConfig): Promise<TeamPolicy> {
  memoryCache = null;
  return loadPolicy(config);
}

/**
 * Load policy directly from a local JSON file (for testing or offline use).
 */
export function loadPolicyFromFile(filePath: string): TeamPolicy {
  const raw = fs.readFileSync(filePath, "utf-8");
  return JSON.parse(raw) as TeamPolicy;
}

// --- Internal ---

async function fetchFromApi(config: SafetyGuardConfig): Promise<TeamPolicy> {
  const url = `${config.api_url}/policy/${config.team_id}`;
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${config.api_key}`,
      "Content-Type": "application/json",
    },
    signal: AbortSignal.timeout(5000),
  });

  if (!res.ok) {
    throw new Error(`Policy API returned ${res.status}: ${res.statusText}`);
  }

  return (await res.json()) as TeamPolicy;
}

function loadFromDisk(config: SafetyGuardConfig): CachedPolicy | null {
  try {
    const cachePath = getCachePath(config);
    if (!fs.existsSync(cachePath)) return null;
    const raw = fs.readFileSync(cachePath, "utf-8");
    return JSON.parse(raw) as CachedPolicy;
  } catch {
    return null;
  }
}

function saveToDisk(config: SafetyGuardConfig, cached: CachedPolicy): void {
  try {
    const cachePath = getCachePath(config);
    const dir = path.dirname(cachePath);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(cachePath, JSON.stringify(cached, null, 2));
  } catch {
    // Non-fatal: disk caching is best-effort
  }
}

function loadLocalPolicyFile(): TeamPolicy | null {
  const candidates = [
    path.join(process.cwd(), ".claude", "team-policy.json"),
    path.join(process.cwd(), "team-policy.json"),
  ];

  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        const raw = fs.readFileSync(candidate, "utf-8");
        return JSON.parse(raw) as TeamPolicy;
      }
    } catch {
      continue;
    }
  }
  return null;
}

function isCacheExpired(cached: CachedPolicy, ttlSeconds: number): boolean {
  const ageMs = Date.now() - cached.fetched_at;
  return ageMs > ttlSeconds * 1000;
}
