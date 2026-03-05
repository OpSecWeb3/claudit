# Claudit (safety-guard) Architecture

## Table of Contents

1. [System Architecture](#1-system-architecture)
2. [Component Design](#2-component-design)
3. [Security Model](#3-security-model)
4. [Enforcement Modes](#4-enforcement-modes)
5. [Extension Points](#5-extension-points)
6. [Design Decisions](#6-design-decisions)

---

## 1. System Architecture

### High-Level Overview

Claudit operates as a three-layer safety system that interposes between Claude Code and developer actions. It uses Claude Code's native hook system to intercept tool invocations, user prompts, and tool outputs -- requiring no modifications to Claude Code itself.

```
+------------------------------------------------------------------+
|                     LAYER 1: Claude Code Runtime                  |
|                                                                   |
|  Developer <--> Claude Code <--> Tool Execution (Bash, MCP, etc) |
|                     |                                             |
|         hooks: PreToolUse / PostToolUse / UserPromptSubmit        |
+---------------------|--------------------------------------------+
                      | stdin (JSON)
                      v
+------------------------------------------------------------------+
|              LAYER 2: Local Safety Daemon (hooks/CLI)             |
|                                                                   |
|  safety-guard CLI    +----> Credential Scanner                   |
|   - check-tool       |                                            |
|   - scan-input       +----> Sensitive Action Scanner              |
|   - audit-output     |                                            |
|                      +----> Policy Engine (allowlist/blocklist)    |
|                      |                                            |
|                      +----> Policy Cache (memory -> disk)         |
|                                                                   |
|  Exit code 0 = allow    Exit code 2 = block                      |
+---------------------|--------------------------------------------+
                      | HTTPS (fire-and-forget)
                      v
+------------------------------------------------------------------+
|              LAYER 3: Central Safety API                          |
|                                                                   |
|  Express Server (port 3700)                                       |
|   - GET  /policy/:team_id     (serve team policy)                 |
|   - PUT  /policy/:team_id     (update team policy)                |
|   - POST /violations          (receive violation reports)         |
|   - GET  /violations          (query violation history)           |
|   - POST /api-keys            (bootstrap API keys)                |
|                                                                   |
|  SQLite Store (WAL mode)                                          |
|   - policies table                                                |
|   - violations table (indexed by user, type, severity, timestamp) |
|   - api_keys table (SHA-256 hashed)                               |
+------------------------------------------------------------------+
```

### Data Flow: PreToolUse Event

This is the primary enforcement path. It fires before every tool invocation.

```
Claude Code invokes tool (e.g., mcp__github__create_issue)
    |
    v
[1] Claude Code serializes hook event as JSON to stdin:
    { "tool_name": "mcp__github__create_issue", "tool_input": {...} }
    |
    v
[2] `safety-guard check-tool` reads stdin, parses JSON
    |
    v
[3] loadConfig() -- reads ~/.claude/safety-guard/safety-guard.json
    |                or .claude/safety-guard.json (project-local)
    |                or falls back to env vars
    v
[4] loadPolicy(config) -- 6-layer cache chain (see Section 2)
    |
    v
[5] handleHook() orchestrates three checks in sequence:
    |
    |--[5a] Extension allowlist check:
    |       If tool_name starts with "mcp__", extract server name
    |       and check against policy.extensions.mcp_servers
    |
    |--[5b] Credential scan on JSON.stringify(tool_input):
    |       18 regex patterns for known credential formats
    |       + env var export detection
    |       + env var reference detection in network commands
    |
    |--[5c] Sensitive action scan (Bash tool only):
    |       14 regex patterns for destructive commands
    |       (rm -rf, DROP TABLE, reverse shells, etc.)
    |
    v
[6] Apply enforcement mode to each violation:
    enforce -> "blocked"  |  warn -> "warned"  |  audit-only -> "logged"
    |
    v
[7] reportViolations() -- fire-and-forget POST to central API
    |                      falls back to local JSONL log on failure
    v
[8] Determine exit code:
    - Any "blocked" violation  --> stderr message, exit(2) --> Claude Code BLOCKS the tool
    - Any "warned" violation   --> stderr message, exit(0) --> Claude Code ALLOWS but user sees warning
    - No violations / logged   --> exit(0) --> Claude Code ALLOWS the tool
```

### Data Flow: UserPromptSubmit Event

This fires when the user submits a prompt, before Claude processes it.

```
User types/pastes prompt into Claude Code
    |
    v
[1] Claude Code sends hook event:
    { "user_prompt": "Deploy with API_KEY=sk-ant-..." }
    |
    v
[2] `safety-guard scan-input` reads stdin
    |
    v
[3] handleHook() with hook_type="UserPromptSubmit":
    - Runs credential scanner on user_prompt text
    - No extension allowlist checks (not a tool call)
    - No sensitive action checks (not a command)
    |
    v
[4] Same enforcement/reporting/exit-code logic as PreToolUse
    |
    v
[5] If blocked: Claude Code rejects the prompt before sending to model
    If allowed: prompt proceeds normally
```

---

## 2. Component Design

### `scanners/credentials.ts` -- Pattern-Based Credential Detection

**Purpose:** Detect credentials in arbitrary text -- tool inputs, user prompts, and tool outputs.

**Three scanning layers:**

1. **Known credential patterns (18 regexes).** Each pattern targets a specific credential format with known structure: AWS keys (`AKIA...`), GitHub PATs (`ghp_...`), Slack tokens (`xoxb-...`), Stripe keys (`sk_live_...`), private key headers, JWTs, GCP service account JSON, OpenAI keys, Anthropic keys, authorization headers, curl credential flags, generic secret assignments, and database URLs with embedded credentials.

2. **Env var export detection.** Matches `export VAR=value`, `declare -x VAR=value`, and bare `VAR=value` assignments. Only flags variables whose names match the `SECRET_VAR_NAME_PATTERN` regex (containing words like `SECRET`, `PASSWORD`, `TOKEN`, `API_KEY`, etc.) AND have values of 8+ characters. This avoids false positives on benign assignments.

3. **Env var reference detection.** Matches `$VAR` and `${VAR}` references, but only within lines that also contain network commands (`curl`, `wget`, `http`, `fetch`, `request`). This targets exfiltration scenarios where a secret env var is passed to a network tool.

**The `SAFE_` prefix bypass:** Variables whose names start with a configured safe prefix (default: `SAFE_`, `PUBLIC_`) are skipped by both env var scanners. This lets teams explicitly mark variables as non-sensitive. The safe prefixes are configurable via `TeamPolicy.credential_scan.safe_env_prefixes`. When a variable is flagged, the violation's `bypass_hint` field tells the user how to rename the variable to suppress the finding.

**Redaction:** Matched credential values are redacted before inclusion in violation reports. Values longer than 8 characters show only the first 4 and last 2 characters with asterisks in between. Shorter values are fully masked.

**Fast path:** `containsCredentials()` provides a boolean-only check using the 18 known patterns, useful when callers only need to know if scanning is worthwhile.

### `scanners/sensitive-actions.ts` -- Command Pattern Matching

**Purpose:** Detect destructive or dangerous shell commands in Bash tool inputs.

**14 patterns organized by severity:**

| Severity | Patterns |
|----------|----------|
| critical | `rm -rf`, `DROP TABLE`, `DROP DATABASE`, pipe-to-shell (`curl | bash`), `wget -O - | sh`, env var exfiltration via network tools, reverse shell patterns, disk wipe (`dd if=... of=/dev/...`) |
| high     | `TRUNCATE TABLE`, `git push --force`, `git reset --hard`, `chmod 777`, firewall disable |
| medium   | `killall -9`, `pkill -9` |

Each pattern returns a violation with the `command_preview` truncated to 200 characters. The scanner runs against the full command string from `tool_input.command`.

### `policy/allowlist.ts` -- Allowlist/Blocklist Enforcement

**Purpose:** Determine whether a given extension (MCP server, hook command, or skill) is permitted by the team policy.

**Three modes per extension type:**

- **`allowlist`** (default secure): Only explicitly listed items are permitted. Everything else is blocked. For MCP servers, matching is by server name. For hooks, matching is by command prefix (e.g., `eslint --fix` allows `eslint --fix src/file.ts`). For skills, matching is exact string equality.

- **`blocklist`**: Everything is permitted except explicitly listed items. Useful during migration from open to locked-down.

- **`open`**: Everything is permitted. No allowlist checks. Blocked patterns for hooks still apply even in open mode.

**Hook command checking** has two layers:
1. Blocked patterns are checked first and always apply, regardless of mode. Patterns use glob syntax converted to regex via `globToRegex()` (which escapes regex metacharacters, then converts `*` to `.*` and `?` to `.`).
2. In `allowlist` mode, the command must match or start with one of the allowed commands (prefix matching with space delimiter).

**`buildBlockedViolation()`** constructs a standardized `Violation` object from a failed allowlist check, including the extension type, identifier, and reason.

### `policy/loader.ts` -- 6-Layer Cache Fallback Chain

**Purpose:** Ensure the team policy is always available, even when offline or when the central API is down.

The policy loading chain tries each layer in order, stopping at the first success:

```
[1] Memory cache (in-process variable)
    |-- Hit + not expired? --> return
    v
[2] Disk cache (~/.claude/safety-guard/policy-cache.json)
    |-- Hit + not expired? --> promote to memory, return
    v
[3] Remote API (GET /policy/:team_id with Bearer auth, 5s timeout)
    |-- Success? --> save to memory + disk, return
    v
[4] Stale disk cache (same file as layer 2, but ignoring TTL)
    |-- Exists? --> promote to memory, return
    v
[5] Local policy file (.claude/team-policy.json or ./team-policy.json)
    |-- Exists? --> promote to memory, return
    v
[6] Default permissive policy (hardcoded, enforcement="audit-only", all modes="open")
```

**Cache TTL** is configurable via `config.policy_cache_ttl_seconds` (default: 3600 seconds / 1 hour). Expiry is calculated as `Date.now() - cached.fetched_at > ttlSeconds * 1000`.

**API fetch** uses `AbortSignal.timeout(5000)` to ensure a 5-second hard timeout. This prevents slow networks from blocking the developer.

**Disk cache writes are best-effort.** Failures in `saveToDisk()` are silently caught -- the system continues without disk persistence rather than crashing.

### `hooks/handler.ts` -- Core Orchestrator

**Purpose:** Central coordination point that combines all scanners, applies policy, and produces the final allow/block/warn decision.

**`handleHook(config, input)`** is the single entry point for all three hook types:

- **PreToolUse:** Runs extension allowlist check (for `mcp__` prefixed tools, extracts server name), credential scan on serialized `tool_input`, and sensitive action scan (Bash tool only, on `tool_input.command`).
- **PostToolUse:** Runs credential scan on `tool_output`.
- **UserPromptSubmit:** Runs credential scan on `user_prompt`.

**Enforcement override:** `config.enforcement_override` takes precedence over `policy.enforcement`. This lets individual developers or CI environments override the team default (e.g., running in `enforce` locally while the team policy is `warn`).

**Violation rewriting:** After all scanners run, each violation's `enforcement_action` is overwritten based on the effective enforcement mode. This means scanners always produce violations with `enforcement_action: "blocked"`, and the handler normalizes them.

**Fire-and-forget reporting:** `reportViolations()` is called with `.catch(() => {})` -- the promise is neither awaited nor allowed to propagate errors. This is the critical path that ensures reporting never blocks the developer.

**Result building:** `buildResult()` examines all violations to determine the final action:
- Any `blocked` violation --> `action: "block"`
- Any `warned` violation (and none blocked) --> `action: "warn"`
- Only `logged` violations (or none) --> `action: "allow"`

Messages are formatted as `[BLOCKED|WARNING|AUDIT] type: detail` and joined with newlines.

### `reporter.ts` -- Fire-and-Forget Reporting

**Purpose:** Send violation reports to the central API without blocking the hook process.

**Primary path:** HTTP POST to `{api_url}/violations` with Bearer auth and 5-second timeout. The request body is a `ViolationReport` containing the violations array and context (tool name, hook type).

**Fallback path:** On any network error (timeout, DNS failure, connection refused), violations are appended to `~/.claude/safety-guard/logs/violations.jsonl` as one JSON object per line. This ensures an audit trail even when the central API is unreachable.

**Error handling strategy:** Three levels of resilience:
1. HTTP non-2xx: logs warning to stderr, does not throw.
2. Network error: logs warning to stderr, writes to local file.
3. Local file write failure: silently caught ("truly best-effort").

The reporter never throws and never blocks.

### `api/store.ts` -- SQLite Schema and Data Access

**Purpose:** Persistent storage for the central API server.

**SQLite configuration:**
- WAL (Write-Ahead Logging) mode for concurrent read/write performance.
- Foreign keys enabled.
- Database location: `$SAFETY_GUARD_DATA_DIR` or `~/.claude/safety-guard/data/safety-guard.db`.

**Schema (3 tables):**

```sql
policies (
  team_id     TEXT PRIMARY KEY,
  policy_json TEXT NOT NULL,       -- serialized TeamPolicy JSON
  updated_at  TEXT NOT NULL
)

violations (
  id                 TEXT PRIMARY KEY,  -- crypto.randomUUID()
  type               TEXT NOT NULL,     -- blocked_extension | credential_detected | sensitive_action
  severity           TEXT NOT NULL,     -- critical | high | medium | low
  details_json       TEXT NOT NULL,
  timestamp          TEXT NOT NULL,
  user_id            TEXT NOT NULL,
  session_id         TEXT,
  enforcement_action TEXT NOT NULL,     -- blocked | warned | logged
  context_json       TEXT,
  created_at         TEXT NOT NULL DEFAULT (datetime('now'))
)

api_keys (
  key_hash   TEXT PRIMARY KEY,   -- SHA-256 hex digest
  team_id    TEXT NOT NULL,
  label      TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
)
```

**Indexes** on `violations`: `user_id`, `type`, `severity`, `timestamp` -- supporting the common query filters.

**Prepared statements** are created once at store initialization and reused across requests, avoiding repeated SQL parsing overhead.

**Bulk insert** for violations uses `db.transaction()` to wrap multiple inserts in a single SQLite transaction, providing atomicity and performance.

**API key generation:** Keys are formatted as `sg_{64 hex chars}` (32 random bytes). Only the SHA-256 hash is stored.

### `api/server.ts` -- Express Routes and Auth Middleware

**Purpose:** HTTP API for policy distribution and violation collection.

**Auth middleware (`requireAuth`):** Extracts the Bearer token from the `Authorization` header, hashes it with SHA-256, and looks up the hash in the `api_keys` table. Returns 401 for missing/malformed headers, 403 for invalid keys.

**Routes:**

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/health` | No | Liveness check |
| GET | `/policy/:team_id` | Yes | Serve team policy JSON |
| PUT | `/policy/:team_id` | Yes | Update team policy |
| POST | `/violations` | Yes | Receive violation reports |
| GET | `/violations` | Yes | Query violations with filters (user_id, type, severity, limit, offset) |
| POST | `/api-keys` | Admin | Bootstrap new API keys (requires `SAFETY_GUARD_ADMIN_KEY` env var) |

**Critical violation logging:** When violations are POSTed, any with `severity: "critical"` are also logged to `console.log` for immediate server-side visibility (e.g., for log aggregation/alerting systems).

---

## 3. Security Model

### Fail-Open Design

Every CLI command (`check-tool`, `scan-input`, `audit-output`) wraps its entire execution in a try/catch that logs the error to stderr and exits with code 0 (allow). This means:

- If the config file is missing or corrupt: the tool call proceeds.
- If the policy API is unreachable and no cache exists: the tool call proceeds (using the default permissive policy).
- If a scanner throws an unexpected error: the tool call proceeds.
- If stdin parsing fails: the tool call proceeds.

**Rationale:** In a developer tool, false negatives (missing a violation) are preferable to false positives (blocking legitimate work). A broken safety system that blocks all tool calls would be immediately disabled by developers, providing zero protection. A fail-open system that occasionally misses an edge case still provides value for the common case.

**When to choose fail-closed instead:** If claudit is deployed in environments where the cost of a missed violation exceeds the cost of developer friction (e.g., production deployment pipelines, compliance-sensitive environments), the fail-open catches should be changed to `process.exit(2)`. This is not the default because the primary use case is interactive development.

### API Key Hashing

API keys are never stored in plaintext in the database. The flow:

1. `createApiKey()` generates `sg_` + 32 random bytes (hex-encoded).
2. The plaintext key is returned to the caller exactly once.
3. Only `crypto.createHash("sha256").update(key).digest("hex")` is stored in the `api_keys` table.
4. On every authenticated request, the Bearer token is hashed with SHA-256 and compared against stored hashes.

This means a database compromise does not directly expose API keys. An attacker would need to brute-force 256-bit random keys, which is computationally infeasible.

### Exit Code Semantics

Claude Code's hook system uses exit codes to determine enforcement:

- **Exit code 0:** The hook approves the action. Claude Code proceeds.
- **Exit code 2:** The hook rejects the action. Claude Code blocks the tool call and shows the stderr output to the user.

The CLI commands map their internal `HookResult.action` to these codes:
- `action: "block"` --> `process.exit(2)` (only in `enforce` mode)
- `action: "warn"` --> `process.exit(0)` with stderr message
- `action: "allow"` --> `process.exit(0)` silently

### Fail-Open vs Fail-Closed Tradeoff

| Aspect | Fail-Open (current) | Fail-Closed (alternative) |
|--------|---------------------|---------------------------|
| Error in scanner | Tool call proceeds | Tool call blocked |
| Missing config | Tool call proceeds | Tool call blocked |
| API unreachable + no cache | Default permissive policy | All extensions blocked |
| Developer experience | Minimal friction | Potential false blocks |
| Security guarantee | Best-effort | Strict enforcement |
| Adoption risk | Low (transparent) | High (developers disable it) |

The current design chooses fail-open for adoption. Teams requiring fail-closed can set `enforcement: "enforce"` in their policy AND modify the error handlers to exit with code 2.

---

## 4. Enforcement Modes

Three modes control what happens when a violation is detected.

### Mode: `enforce`

```
Violation detected
    |
    v
enforcement_action = "blocked"
    |
    v
Report to central API (fire-and-forget)
    |
    v
Exit code 2 --> Claude Code BLOCKS the tool/prompt
    |
    v
User sees: [BLOCKED] credential_detected: AWS Access Key ID
```

All violations result in hard blocks. The tool call or prompt is rejected. The user must modify their input to proceed.

### Mode: `warn`

```
Violation detected
    |
    v
enforcement_action = "warned"
    |
    v
Report to central API (fire-and-forget)
    |
    v
Exit code 0 --> Claude Code ALLOWS the tool/prompt
    |
    v
User sees on stderr: [WARNING] sensitive_action: Git force push
```

Violations are surfaced to the developer but do not block execution. Useful during rollout to build awareness before enforcing.

### Mode: `audit-only`

```
Violation detected
    |
    v
enforcement_action = "logged"
    |
    v
Report to central API (fire-and-forget)
    |
    v
Exit code 0 --> Claude Code ALLOWS the tool/prompt
    |
    v
No user-visible output (silent)
```

Violations are recorded centrally but invisible to the developer. Useful for baselining -- understanding what would be flagged before enabling warnings or enforcement.

### Enforcement Resolution Order

```
config.enforcement_override   (local, per-user or per-CI-job)
    |
    |-- if set --> use this
    |
    v
policy.enforcement            (central, per-team)
    |
    |-- use this
```

This allows a team to set `audit-only` centrally while individual security engineers run `enforce` locally for testing.

---

## 5. Extension Points

### Adding New Credential Patterns

**File:** `src/scanners/credentials.ts`

Add an entry to the `CREDENTIAL_PATTERNS` array:

```typescript
{
  name: "datadog_api_key",          // unique identifier
  pattern: /DD_API_KEY=[a-f0-9]{32}/,  // regex matching the credential
  severity: "critical",             // critical | high | medium | low
  description: "Datadog API Key",   // human-readable label
}
```

The new pattern will automatically be checked by `scanForCredentials()` and `containsCredentials()`. No other changes needed.

### Adding New Sensitive Action Patterns

**File:** `src/scanners/sensitive-actions.ts`

Add an entry to the `SENSITIVE_ACTIONS` array:

```typescript
{
  name: "terraform_destroy",
  pattern: /terraform\s+destroy/,
  severity: "critical",
  description: "Terraform destroy",
}
```

The new pattern will automatically be checked against all Bash tool commands.

### Adding New Extension Types

To add a new extension category beyond MCP servers, hooks, and skills:

1. **`src/types.ts`:** Add the new type to `ExtensionPolicy` interface.
2. **`src/policy/allowlist.ts`:** Add a new `check*()` function following the pattern of `checkMcpServer()`. The internal `checkAllowlist()` helper handles the three-mode logic generically.
3. **`src/hooks/handler.ts`:** Add detection logic in `checkExtensionAllowlist()` to identify when the new extension type is being invoked (e.g., by tool name prefix or tool input structure).
4. **Update the default policy** in `src/policy/loader.ts` to include the new extension type with sensible defaults.

### Adding New Hook Types

Claude Code supports `PreToolUse`, `PostToolUse`, and `UserPromptSubmit`. If new hook types are added to Claude Code:

1. **`src/types.ts`:** Add the new hook type to the `HookInput.hook_type` union.
2. **`src/hooks/handler.ts`:** Add a new branch in `handleHook()` for the new hook type.
3. **`src/cli/commands/`:** Create a new CLI command file following the pattern of `check-tool.ts`.
4. **`src/cli/index.ts`:** Register the new command.
5. **`src/cli/commands/init.ts`:** Add the hook registration to `installHooks()`.

### Adding New Env Var Safe Prefixes

Configure via the team policy without code changes:

```json
{
  "credential_scan": {
    "safe_env_prefixes": ["SAFE_", "PUBLIC_", "DEMO_"]
  }
}
```

---

## 6. Design Decisions

### Hook-Based Architecture (No Fork of Claude Code)

**Decision:** Implement safety as external hook commands rather than forking or patching Claude Code.

**Rationale:**
- Claude Code's hook system (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`) provides the exact interception points needed.
- Hooks are registered in `~/.claude/settings.json` and can be installed/removed without touching Claude Code binaries.
- Upgrades to Claude Code do not break the safety layer (the hook contract is stable).
- Multiple safety tools can coexist as separate hooks.
- The `safety-guard init` command handles hook installation automatically.

**Tradeoff:** Hooks communicate via stdin/stdout/exit-codes, which limits the richness of interaction (e.g., cannot modify tool inputs, only allow or block them).

### Allowlist Over Blocklist (Fail-Closed for Extensions)

**Decision:** Default extension mode is `allowlist`, not `blocklist` or `open`.

**Rationale:**
- New MCP servers, hooks, or skills added by a developer are blocked until explicitly approved by the team policy.
- This prevents supply-chain attacks where a malicious MCP server is installed and immediately gains access to tool execution.
- The `open` mode exists for teams that want opt-in adoption without upfront curation.
- The `blocklist` mode exists for teams that want to block specific known-bad items while allowing everything else.

**Tradeoff:** Requires active policy management. Teams must update their allowlist when adopting new tools. The `audit-only` enforcement mode mitigates this during initial rollout.

### Local Policy Cache (Offline Resilience)

**Decision:** Cache the team policy locally with a 6-layer fallback chain.

**Rationale:**
- Developers work offline (airplanes, poor connectivity, VPN issues).
- The central API may be down for maintenance.
- Hook execution is latency-sensitive -- an API call on every tool invocation would degrade the development experience.
- The 5-second fetch timeout prevents slow networks from blocking hooks.
- Stale cache is preferred over no cache: an hour-old policy is better than no policy.
- The default permissive fallback ensures the system never hard-fails.

**Tradeoff:** Policy changes take up to `policy_cache_ttl_seconds` (default: 1 hour) to propagate. `safety-guard init` forces an immediate refresh.

### SQLite Over Postgres (Single-Binary Deployable)

**Decision:** Use SQLite (via `better-sqlite3`) for the central API's data store.

**Rationale:**
- Zero external dependencies: no database server to provision, configure, or maintain.
- WAL mode provides adequate concurrent read/write performance for the expected load (violation reports from a team of developers).
- The entire system can be deployed as a single Node.js process with an embedded database file.
- Prepared statements provide good query performance without an ORM.
- Migration to Postgres is straightforward if scale demands it -- the `Store` interface abstracts the data layer.

**Tradeoff:** Single-writer limitation means the API server cannot be horizontally scaled without moving to a client-server database. For teams larger than ~100 developers, Postgres would be recommended.

### Fire-and-Forget Reporting (Never Blocks the Developer)

**Decision:** Violation reporting to the central API is asynchronous and non-blocking.

**Rationale:**
- The hook process must exit quickly. Claude Code waits for the hook to complete before proceeding.
- A slow or failed report should never add latency to the developer's workflow.
- The local JSONL fallback ensures no violations are lost even when the API is unreachable.
- The `.catch(() => {})` pattern intentionally swallows all reporting errors.

**Tradeoff:** There is a small window where a violation could be lost: if the process exits before the HTTP request completes AND the local log write also fails. In practice, the 5-second timeout and local fallback make this extremely unlikely.
