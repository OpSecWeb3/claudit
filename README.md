# claudit

**Safety abstraction for Claude Code extensions**

`npm: @radius/safety-guard` | `v0.1.0`

<!-- Badges placeholder -->
<!-- ![CI](https://img.shields.io/github/actions/workflow/status/...) -->
<!-- ![npm](https://img.shields.io/npm/v/@radius/safety-guard) -->
<!-- ![License](https://img.shields.io/badge/license-MIT-blue) -->

---

## Table of Contents

- [Overview](#overview)
- [How It Works](#how-it-works)
- [Quick Start](#quick-start)
- [Features](#features)
- [CLI Reference](#cli-reference)
  - [init](#init)
  - [check-tool](#check-tool)
  - [scan-input](#scan-input)
  - [audit-output](#audit-output)
  - [status](#status)
- [Policy Configuration](#policy-configuration)
- [Safe Prefix Bypass](#safe-prefix-bypass)
- [API Endpoints](#api-endpoints)
- [Project Structure](#project-structure)
- [License](#license)

---

## Overview

claudit is a safety layer for [Claude Code](https://docs.anthropic.com/en/docs/claude-code) extensions. It enforces team-defined allowlists for MCP servers, hooks, and skills; scans prompts, tool inputs, and tool outputs for leaked credentials; detects sensitive shell actions; and reports all violations to a central API for audit and alerting.

It ships as a CLI (`safety-guard`) that plugs into Claude Code's hook system, plus a lightweight Express/SQLite API server for centralized policy management and violation tracking.

---

## How It Works

claudit operates through Claude Code's hook lifecycle. When a developer runs Claude Code, hooks invoke the `safety-guard` CLI at key points. The CLI loads the team policy (from cache or the central API), evaluates the event, and either allows, warns, or blocks the action.

```
  Developer runs Claude Code
           |
           v
  +--------------------+
  |   Claude Code       |
  |   Hook System       |
  +----+---------+------+
       |         |        \
       v         v         v
  PreToolUse  PostToolUse  UserPromptSubmit
       |         |              |
       v         v              v
  +----------------------------------------+
  |         safety-guard CLI               |
  |                                        |
  |  1. Load team policy (mem/disk/API)    |
  |  2. Check extension allowlist          |
  |  3. Scan for credentials               |
  |  4. Detect sensitive actions           |
  |  5. Apply enforcement mode             |
  |  6. Report violations (fire-and-forget)|
  +----------------------------------------+
       |                    |
       v                    v
   allow / warn          block
   (exit 0)              (exit 2)
                            |
                            v
                  +-------------------+
                  |  Central API      |
                  |  (SQLite store)   |
                  +-------------------+
```

**Exit codes:**
- `0` -- allow (or warn, with message on stderr)
- `2` -- block (violation message on stderr)

If the safety check itself fails (network error, config missing), the CLI fails open (exit 0) and logs the error to stderr.

---

## Quick Start

### 1. Install

```bash
npm install @radius/safety-guard
```

Or, for development:

```bash
git clone <repo-url>
cd safety-guard
npm install
npm run build
```

### 2. Start the central API

Set an admin bootstrap key and start the server:

```bash
export SAFETY_GUARD_ADMIN_KEY="your-admin-bootstrap-key"
npm run start:api
# Listening on port 3700
```

### 3. Create an API key for your team

```bash
curl -X POST http://localhost:3700/api-keys \
  -H "Authorization: Bearer your-admin-bootstrap-key" \
  -H "Content-Type: application/json" \
  -d '{"team_id": "my-team", "label": "dev-key"}'
```

The response contains the API key (`sg_...`). Store it securely.

### 4. Upload a team policy

```bash
curl -X PUT http://localhost:3700/policy/my-team \
  -H "Authorization: Bearer sg_..." \
  -H "Content-Type: application/json" \
  -d @team-policy.json
```

See [Policy Configuration](#policy-configuration) for the full schema.

### 5. Initialize per developer

Each developer runs `init` once to configure their local machine and install Claude Code hooks:

```bash
npx safety-guard init \
  --team my-team \
  --api-key sg_... \
  --api-url http://localhost:3700
```

This command:
- Saves configuration to `~/.claude/safety-guard/safety-guard.json`
- Installs hook entries into `~/.claude/settings.json`
- Fetches and caches the team policy

### 6. Verify

```bash
npx safety-guard status
```

---

## Features

- **Extension allowlist enforcement** -- Controls which MCP servers, hook commands, and skills are permitted. Supports three list modes per extension type: `allowlist`, `blocklist`, and `open`.

- **Credential scanning (18 patterns)** -- Detects AWS keys, GitHub PATs, Slack tokens, Stripe keys, private keys, JWTs, GCP service account keys, OpenAI/Anthropic API keys, authorization headers, curl credentials, generic secret assignments, and database URLs with embedded credentials.

- **Environment variable detection** -- Flags exports of secret-looking environment variables (`export API_KEY=...`) and references to them in network commands (`curl ... $SECRET_TOKEN`). Supports a configurable safe prefix bypass (see [Safe Prefix Bypass](#safe-prefix-bypass)).

- **Sensitive action detection (14 patterns)** -- Identifies dangerous shell commands including recursive force delete, SQL DROP/TRUNCATE, git force push, git hard reset, world-writable chmod, pipe-to-shell, environment variable exfiltration, reverse shells, disk wipe commands, force kill, and firewall disablement.

- **Three enforcement modes** -- `enforce` (block violations), `warn` (allow but emit warnings), and `audit-only` (silently log). The mode is set in the team policy and can be overridden per developer via the local config.

- **Central API with SQLite** -- A lightweight Express server backed by SQLite (WAL mode) stores team policies, records violations, and manages API keys. Violations are indexed by user, type, severity, and timestamp.

- **Layered policy caching** -- Policy resolution follows a priority chain: in-memory cache, disk cache (`~/.claude/safety-guard/policy-cache.json`), remote API, stale disk cache, local project file (`.claude/team-policy.json`), and finally a default permissive policy. Cache TTL is configurable.

- **Fire-and-forget reporting** -- Violation reports are sent asynchronously with a 5-second timeout. If the API is unreachable, violations are appended to a local JSONL log file (`~/.claude/safety-guard/logs/violations.jsonl`).

---

## CLI Reference

The CLI binary is `safety-guard`. All commands read configuration from `~/.claude/safety-guard/safety-guard.json` or `.claude/safety-guard.json` in the current project directory.

### init

Initialize claudit for the current user and install Claude Code hooks.

```
safety-guard init --team <team_id> --api-key <key> [--api-url <url>] [--enforcement <mode>]
```

| Option            | Required | Default                 | Description                          |
|-------------------|----------|-------------------------|--------------------------------------|
| `--team`          | Yes      | --                      | Team identifier                      |
| `--api-key`       | Yes      | --                      | API key for the central safety API   |
| `--api-url`       | No       | `http://localhost:3700` | Safety API base URL                  |
| `--enforcement`   | No       | (uses policy default)   | Local enforcement mode override      |

Installs three hooks into `~/.claude/settings.json`:
- `PreToolUse` (matcher: `*`) runs `safety-guard check-tool`
- `PostToolUse` (matcher: `Bash`) runs `safety-guard audit-output`
- `UserPromptSubmit` runs `safety-guard scan-input`

### check-tool

Pre-tool-use hook. Receives hook JSON on stdin, checks the extension allowlist, scans tool input for credentials, and detects sensitive actions in Bash commands.

```
safety-guard check-tool [--tool <name>]
```

Stdin JSON shape:

```json
{
  "tool_name": "mcp__github__create_issue",
  "tool_input": { "command": "..." }
}
```

Exit codes: `0` (allow/warn), `2` (block).

### scan-input

User prompt hook. Scans the user's prompt text for pasted credentials.

```
safety-guard scan-input
```

Stdin JSON shape:

```json
{
  "user_prompt": "Deploy with API_KEY=sk-ant-..."
}
```

### audit-output

Post-tool-use hook. Scans tool output for leaked credentials.

```
safety-guard audit-output
```

Stdin JSON shape:

```json
{
  "tool_name": "Bash",
  "tool_output": "..."
}
```

### status

Display current configuration, cached policy summary, and recent local violations.

```
safety-guard status
```

Example output:

```
=== safety-guard status ===

Team:        my-team
User:        jdoe
API URL:     http://localhost:3700
Cache TTL:   3600s

Policy version:  1.0
Enforcement:     enforce
Last updated:    2026-03-01T12:00:00Z

Extension policies:
  MCP servers:  mode=allowlist, 2 allowed
  Hooks:        mode=allowlist, 3 allowed, 3 blocked patterns
  Skills:       mode=allowlist, 2 allowed

No violations logged locally.
```

---

## Policy Configuration

The team policy is a JSON document stored in the central API. Below is the full schema with explanations.

```jsonc
{
  // Schema version
  "version": "1.0",

  // Team identifier (must match the team_id used in init)
  "team_id": "my-team",

  // Global enforcement mode:
  //   "enforce"    - block violations (exit 2)
  //   "warn"       - allow but emit warnings on stderr
  //   "audit-only" - silently log, never block or warn
  "enforcement": "enforce",

  // Extension allowlist configuration
  "extensions": {

    // MCP server policy
    "mcp_servers": {
      // "allowlist" - only listed servers permitted
      // "blocklist" - listed servers blocked, all others permitted
      // "open"      - all servers permitted
      "mode": "allowlist",

      // Array of allowed (or blocked) MCP servers
      "allowed": [
        {
          "name": "github",
          "source": "npm:@modelcontextprotocol/server-github",
          "sha256": "optional-integrity-hash"
        },
        {
          "name": "filesystem",
          "source": "npm:@modelcontextprotocol/server-filesystem"
        }
      ]
    },

    // Hook command policy
    "hooks": {
      "mode": "allowlist",

      // Commands allowed as hook entries
      // Prefix matching: "eslint --fix" also permits "eslint --fix src/file.ts"
      "allowed_commands": [
        "eslint --fix",
        "prettier --write",
        "safety-guard check-tool"
      ],

      // Glob patterns that are always blocked, regardless of mode
      // Applied before the allowlist check
      "blocked_patterns": [
        "curl *",
        "wget *",
        "nc *"
      ]
    },

    // Skill policy
    "skills": {
      "mode": "allowlist",

      // Skill names permitted (or blocked, depending on mode)
      "allowed": [
        "commit-and-push",
        "simplify"
      ]
    }
  },

  // Optional: credential scanning configuration
  "credential_scan": {
    // Env var prefixes that bypass credential scanning
    // Variables starting with these prefixes are treated as intentional
    "safe_env_prefixes": ["SAFE_", "PUBLIC_"]
  },

  // Managed by the API (set automatically on save)
  "updated_at": "2026-03-01T12:00:00.000Z"
}
```

---

## Safe Prefix Bypass

claudit scans for environment variables that look like they hold secrets (names containing `SECRET`, `PASSWORD`, `TOKEN`, `API_KEY`, `AUTH`, `CREDENTIAL`, `PRIVATE_KEY`, `ACCESS_KEY`, or `SESSION_KEY`). When such a variable is exported or referenced in a network command, it triggers a credential violation.

To mark an environment variable as intentionally safe, prefix its name with `SAFE_` (or any prefix listed in `credential_scan.safe_env_prefixes`).

**Default safe prefixes:** `SAFE_`, `PUBLIC_`

### Examples

```bash
# BLOCKED -- secret-looking variable exported with a value
export API_KEY=sk-live-abc123def456

# ALLOWED -- same variable with SAFE_ prefix, treated as intentional
export SAFE_API_KEY=sk-live-abc123def456

# BLOCKED -- secret-looking variable used in a network command
curl -H "Authorization: Bearer $AUTH_TOKEN" https://api.example.com

# ALLOWED -- safe-prefixed variable in the same context
curl -H "Authorization: Bearer $SAFE_AUTH_TOKEN" https://api.example.com
```

Violation details include a `bypass_hint` field suggesting the rename:

```
Rename to SAFE_API_KEY to mark as intentional
```

You can configure custom prefixes in the team policy:

```json
{
  "credential_scan": {
    "safe_env_prefixes": ["SAFE_", "PUBLIC_", "DEMO_"]
  }
}
```

---

## API Endpoints

The central API runs on port 3700 by default (configurable via `SAFETY_GUARD_PORT`).

| Method | Path                | Auth     | Description                              |
|--------|---------------------|----------|------------------------------------------|
| GET    | `/health`           | None     | Health check. Returns `{"status": "ok"}` |
| GET    | `/policy/:team_id`  | API key  | Retrieve the team policy                 |
| PUT    | `/policy/:team_id`  | API key  | Create or update the team policy         |
| POST   | `/violations`       | API key  | Submit violation reports                 |
| GET    | `/violations`       | API key  | Query violations with filters            |
| POST   | `/api-keys`         | Admin key| Create a new API key for a team          |

### Authentication

All authenticated endpoints require an `Authorization: Bearer <key>` header.

- **API key** endpoints accept keys created via `/api-keys` (format: `sg_...`). Keys are stored as SHA-256 hashes.
- The `/api-keys` endpoint requires the `SAFETY_GUARD_ADMIN_KEY` environment variable as the bearer token.

### Query parameters for GET /violations

| Parameter  | Type   | Description                          |
|------------|--------|--------------------------------------|
| `team_id`  | string | Filter by team                       |
| `user_id`  | string | Filter by user                       |
| `type`     | string | Filter by violation type             |
| `severity` | string | Filter by severity level             |
| `limit`    | number | Max results (default: 50)            |
| `offset`   | number | Pagination offset (default: 0)       |

### Environment variables for the API server

| Variable                   | Default                                    | Description                |
|----------------------------|--------------------------------------------|----------------------------|
| `SAFETY_GUARD_PORT`        | `3700`                                     | Server listen port         |
| `SAFETY_GUARD_ADMIN_KEY`   | (none, required for `/api-keys`)           | Admin bootstrap key        |
| `SAFETY_GUARD_DATA_DIR`    | `~/.claude/safety-guard/data`              | SQLite database directory  |

---

## Project Structure

```
safety-guard/
  package.json
  tsconfig.json
  src/
    types.ts                        # All TypeScript interfaces and type aliases
    config.ts                       # Config loading/saving (~/.claude/safety-guard/)
    reporter.ts                     # Fire-and-forget violation reporting to API
    cli/
      index.ts                      # CLI entry point (commander setup)
      commands/
        init.ts                     # init command: save config, install hooks
        check-tool.ts               # PreToolUse hook handler
        scan-input.ts               # UserPromptSubmit hook handler
        audit-output.ts             # PostToolUse hook handler
        status.ts                   # Display config/policy/violations
    hooks/
      index.ts                      # Re-exports
      handler.ts                    # Core hook evaluation logic
    policy/
      index.ts                      # Re-exports
      allowlist.ts                  # Extension allowlist checks (MCP, hooks, skills)
      loader.ts                     # Layered policy loading (memory/disk/API/fallback)
    scanners/
      index.ts                      # Re-exports
      credentials.ts                # Credential pattern matching + env var scanning
      sensitive-actions.ts          # Dangerous command detection (14 patterns)
    api/
      server.ts                     # Express API server
      store.ts                      # SQLite store (policies, violations, API keys)
  tests/
    allowlist.test.ts               # Vitest tests for allowlist logic
```

---

## License

MIT

