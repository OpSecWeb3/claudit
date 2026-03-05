import Database from "better-sqlite3";
import * as crypto from "node:crypto";
import * as path from "node:path";
import * as fs from "node:fs";
import type { TeamPolicy, Violation } from "../types.js";

export interface ViolationQuery {
  team_id?: string;
  user_id?: string;
  type?: string;
  severity?: string;
  limit: number;
  offset: number;
}

export interface Store {
  getPolicy(teamId: string): TeamPolicy | null;
  savePolicy(teamId: string, policy: TeamPolicy): void;
  recordViolations(violations: Violation[], context: Record<string, unknown>): number;
  queryViolations(query: ViolationQuery): { violations: unknown[]; total: number };
  isValidApiKey(key: string): boolean;
  createApiKey(teamId: string, label: string): string;
}

export function createStore(): Store {
  const dbDir = process.env.SAFETY_GUARD_DATA_DIR ||
    path.join(process.env.HOME || "/tmp", ".claude", "safety-guard", "data");
  fs.mkdirSync(dbDir, { recursive: true });

  const db = new Database(path.join(dbDir, "safety-guard.db"));
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");

  // Create tables
  db.exec(`
    CREATE TABLE IF NOT EXISTS policies (
      team_id TEXT PRIMARY KEY,
      policy_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS violations (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      severity TEXT NOT NULL,
      details_json TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      user_id TEXT NOT NULL,
      session_id TEXT,
      enforcement_action TEXT NOT NULL,
      context_json TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_violations_user ON violations(user_id);
    CREATE INDEX IF NOT EXISTS idx_violations_type ON violations(type);
    CREATE INDEX IF NOT EXISTS idx_violations_severity ON violations(severity);
    CREATE INDEX IF NOT EXISTS idx_violations_timestamp ON violations(timestamp);

    CREATE TABLE IF NOT EXISTS api_keys (
      key_hash TEXT PRIMARY KEY,
      team_id TEXT NOT NULL,
      label TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  // Prepared statements
  const stmts = {
    getPolicy: db.prepare("SELECT policy_json FROM policies WHERE team_id = ?"),
    savePolicy: db.prepare(
      "INSERT OR REPLACE INTO policies (team_id, policy_json, updated_at) VALUES (?, ?, ?)"
    ),
    insertViolation: db.prepare(`
      INSERT INTO violations (id, type, severity, details_json, timestamp, user_id, session_id, enforcement_action, context_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `),
    checkApiKey: db.prepare("SELECT 1 FROM api_keys WHERE key_hash = ?"),
    insertApiKey: db.prepare(
      "INSERT INTO api_keys (key_hash, team_id, label) VALUES (?, ?, ?)"
    ),
  };

  return {
    getPolicy(teamId: string): TeamPolicy | null {
      const row = stmts.getPolicy.get(teamId) as { policy_json: string } | undefined;
      if (!row) return null;
      return JSON.parse(row.policy_json);
    },

    savePolicy(teamId: string, policy: TeamPolicy): void {
      policy.team_id = teamId;
      policy.updated_at = new Date().toISOString();
      stmts.savePolicy.run(teamId, JSON.stringify(policy), policy.updated_at);
    },

    recordViolations(violations: Violation[], context: Record<string, unknown>): number {
      const contextJson = JSON.stringify(context);
      const insertMany = db.transaction((items: Violation[]) => {
        for (const v of items) {
          const id = crypto.randomUUID();
          stmts.insertViolation.run(
            id,
            v.type,
            v.severity,
            JSON.stringify(v.details),
            v.timestamp,
            v.user_id,
            v.session_id || null,
            v.enforcement_action,
            contextJson
          );
        }
        return items.length;
      });

      return insertMany(violations);
    },

    queryViolations(query: ViolationQuery) {
      const conditions: string[] = [];
      const params: unknown[] = [];

      if (query.user_id) {
        conditions.push("user_id = ?");
        params.push(query.user_id);
      }
      if (query.type) {
        conditions.push("type = ?");
        params.push(query.type);
      }
      if (query.severity) {
        conditions.push("severity = ?");
        params.push(query.severity);
      }

      const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

      const countRow = db
        .prepare(`SELECT COUNT(*) as total FROM violations ${where}`)
        .get(...params) as { total: number };

      const rows = db
        .prepare(
          `SELECT * FROM violations ${where} ORDER BY timestamp DESC LIMIT ? OFFSET ?`
        )
        .all(...params, query.limit, query.offset);

      return { violations: rows, total: countRow.total };
    },

    isValidApiKey(key: string): boolean {
      const hash = crypto.createHash("sha256").update(key).digest("hex");
      return !!stmts.checkApiKey.get(hash);
    },

    createApiKey(teamId: string, label: string): string {
      const key = `sg_${crypto.randomBytes(32).toString("hex")}`;
      const hash = crypto.createHash("sha256").update(key).digest("hex");
      stmts.insertApiKey.run(hash, teamId, label);
      return key;
    },
  };
}
