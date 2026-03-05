import type { Violation, Severity, CredentialScanPolicy } from "../types.js";

interface CredentialPattern {
  name: string;
  pattern: RegExp;
  severity: Severity;
  description: string;
}

const CREDENTIAL_PATTERNS: CredentialPattern[] = [
  {
    name: "aws_access_key",
    pattern: /AKIA[0-9A-Z]{16}/,
    severity: "critical",
    description: "AWS Access Key ID",
  },
  {
    name: "aws_secret_key",
    pattern: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}["']?/,
    severity: "critical",
    description: "AWS Secret Access Key",
  },
  {
    name: "github_pat",
    pattern: /ghp_[A-Za-z0-9_]{36}/,
    severity: "critical",
    description: "GitHub Personal Access Token",
  },
  {
    name: "github_oauth",
    pattern: /gho_[A-Za-z0-9_]{36}/,
    severity: "critical",
    description: "GitHub OAuth Token",
  },
  {
    name: "github_fine_grained",
    pattern: /github_pat_[A-Za-z0-9_]{22,}/,
    severity: "critical",
    description: "GitHub Fine-grained PAT",
  },
  {
    name: "slack_bot_token",
    pattern: /xoxb-[A-Za-z0-9-]+/,
    severity: "critical",
    description: "Slack Bot Token",
  },
  {
    name: "slack_user_token",
    pattern: /xoxp-[A-Za-z0-9-]+/,
    severity: "critical",
    description: "Slack User Token",
  },
  {
    name: "stripe_secret",
    pattern: /sk_live_[A-Za-z0-9]{24,}/,
    severity: "critical",
    description: "Stripe Secret Key",
  },
  {
    name: "stripe_restricted",
    pattern: /rk_live_[A-Za-z0-9]{24,}/,
    severity: "critical",
    description: "Stripe Restricted Key",
  },
  {
    name: "private_key",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
    severity: "critical",
    description: "Private Key",
  },
  {
    name: "jwt",
    pattern: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+/,
    severity: "high",
    description: "JSON Web Token",
  },
  {
    name: "gcp_service_account",
    pattern: /"type"\s*:\s*"service_account"/,
    severity: "critical",
    description: "GCP Service Account Key",
  },
  {
    name: "openai_key",
    pattern: /sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}/,
    severity: "critical",
    description: "OpenAI API Key",
  },
  {
    name: "anthropic_key",
    pattern: /sk-ant-[A-Za-z0-9_-]{80,}/,
    severity: "critical",
    description: "Anthropic API Key",
  },
  {
    name: "authorization_header",
    pattern: /(?:Authorization|X-Api-Key|X-Auth-Token|Api-Key)\s*:\s*(?:Bearer\s+)?[A-Za-z0-9_\-.]{20,}/i,
    severity: "high",
    description: "Authorization Header with Token",
  },
  {
    name: "curl_credential_flag",
    pattern: /curl\s+.*(?:-u\s+\S+:\S+|-H\s+["'](?:Authorization|X-Api-Key)[:\s][^"']{8,}["'])/i,
    severity: "high",
    description: "Curl command with embedded credentials",
  },
  {
    name: "generic_secret_assignment",
    pattern: /(?:password|secret|token|api_key|apikey|api-key|auth_token)\s*[:=]\s*["'][^"'\s]{8,}["']/i,
    severity: "high",
    description: "Generic Secret Assignment",
  },
  {
    name: "database_url_with_creds",
    pattern: /(?:postgres|mysql|mongodb|redis):\/\/[^:]+:[^@]+@[^\s]+/i,
    severity: "high",
    description: "Database URL with Credentials",
  },
];

/**
 * Redact sensitive content, showing only a small prefix/suffix
 */
function redact(content: string, match: RegExpMatchArray): string {
  const value = match[0];
  const start = match.index ?? 0;
  const contextStart = Math.max(0, start - 20);
  const contextEnd = Math.min(content.length, start + value.length + 20);
  const snippet = content.slice(contextStart, contextEnd);

  const redactedValue =
    value.length <= 8
      ? "****"
      : value.slice(0, 4) + "*".repeat(Math.min(value.length - 6, 20)) + value.slice(-2);

  return snippet.replace(value, redactedValue);
}

// --- Env var patterns ---

/** Variable names that look like they hold secrets */
const SECRET_VAR_NAME_PATTERN =
  /(?:SECRET|PASSWORD|TOKEN|API_KEY|APIKEY|AUTH|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|SESSION_KEY)/i;

/**
 * Matches: export SECRET_VAR=value, SECRET_VAR=value, declare -x SECRET_VAR=value
 * Captures: [1] = full var name, [2] = value
 */
const ENV_EXPORT_PATTERN =
  /(?:export\s+|declare\s+-x\s+)?([A-Z][A-Z0-9_]*)\s*=\s*["']?([^"'\s;]+)["']?/g;

/**
 * Matches env var references in commands: $VAR, ${VAR}
 * Captures: [1] = var name
 */
const ENV_REF_PATTERN = /\$\{?([A-Z][A-Z0-9_]*)\}?/g;

/** Default safe prefixes if none configured */
const DEFAULT_SAFE_PREFIXES = ["SAFE_", "PUBLIC_"];

function getSafePrefixes(policy?: CredentialScanPolicy): string[] {
  return policy?.safe_env_prefixes ?? DEFAULT_SAFE_PREFIXES;
}

function isVarNameSafe(varName: string, safePrefixes: string[]): boolean {
  return safePrefixes.some((prefix) => varName.startsWith(prefix));
}

function isVarNameSecretLooking(varName: string): boolean {
  return SECRET_VAR_NAME_PATTERN.test(varName);
}

/**
 * Scan for secret-looking env var exports (e.g. `export API_KEY=real_value`).
 * Skipped if the var name starts with a safe prefix.
 */
function scanEnvExports(
  content: string,
  userId: string,
  sessionId: string,
  safePrefixes: string[]
): Violation[] {
  const violations: Violation[] = [];
  let match: RegExpExecArray | null;

  // Reset lastIndex for global regex
  ENV_EXPORT_PATTERN.lastIndex = 0;

  while ((match = ENV_EXPORT_PATTERN.exec(content)) !== null) {
    const varName = match[1];
    const value = match[2];

    // Skip safe-prefixed vars
    if (isVarNameSafe(varName, safePrefixes)) continue;

    // Only flag if the var name looks secret-like AND has a non-trivial value
    if (isVarNameSecretLooking(varName) && value.length >= 8) {
      violations.push({
        type: "credential_detected",
        severity: "high",
        details: {
          pattern_name: "env_secret_export",
          description: `Export of secret-looking env var: ${varName}`,
          var_name: varName,
          content_preview: `${varName}=${value.slice(0, 4)}****`,
          bypass_hint: `Rename to ${safePrefixes[0]}${varName} to mark as intentional`,
        },
        timestamp: new Date().toISOString(),
        user_id: userId,
        session_id: sessionId,
        enforcement_action: "blocked",
      });
    }
  }

  return violations;
}

/**
 * Scan for commands referencing secret-looking env vars (e.g. `curl ... $API_KEY`).
 * Skipped if the var name starts with a safe prefix.
 */
function scanEnvVarReferences(
  content: string,
  userId: string,
  sessionId: string,
  safePrefixes: string[]
): Violation[] {
  // Only scan commands that use the variable (curl, wget, etc.)
  const commandPatterns = /(?:curl|wget|http|fetch|request)\s/i;
  if (!commandPatterns.test(content)) return [];

  const violations: Violation[] = [];
  const seen = new Set<string>();
  let match: RegExpExecArray | null;

  ENV_REF_PATTERN.lastIndex = 0;

  while ((match = ENV_REF_PATTERN.exec(content)) !== null) {
    const varName = match[1];

    if (seen.has(varName)) continue;
    seen.add(varName);

    // Skip safe-prefixed vars
    if (isVarNameSafe(varName, safePrefixes)) continue;

    if (isVarNameSecretLooking(varName)) {
      violations.push({
        type: "credential_detected",
        severity: "high",
        details: {
          pattern_name: "env_secret_reference",
          description: `Command references secret-looking env var: $${varName}`,
          var_name: varName,
          content_preview: content.slice(0, 120),
          bypass_hint: `Rename to ${safePrefixes[0]}${varName} to mark as intentional`,
        },
        timestamp: new Date().toISOString(),
        user_id: userId,
        session_id: sessionId,
        enforcement_action: "blocked",
      });
    }
  }

  return violations;
}

/**
 * Scan a string for credentials. Returns violations for each match.
 *
 * @param scanPolicy - optional policy with safe_env_prefixes for bypass
 */
export function scanForCredentials(
  content: string,
  userId: string,
  sessionId: string,
  scanPolicy?: CredentialScanPolicy
): Violation[] {
  const violations: Violation[] = [];
  const seen = new Set<string>();

  // 1. Known credential patterns (literal values)
  for (const { name, pattern, severity, description } of CREDENTIAL_PATTERNS) {
    const match = content.match(pattern);
    if (match && !seen.has(name)) {
      seen.add(name);
      violations.push({
        type: "credential_detected",
        severity,
        details: {
          pattern_name: name,
          description,
          content_preview: redact(content, match),
        },
        timestamp: new Date().toISOString(),
        user_id: userId,
        session_id: sessionId,
        enforcement_action: "blocked",
      });
    }
  }

  // 2. Env var export scanning (export API_KEY=value)
  const safePrefixes = getSafePrefixes(scanPolicy);
  violations.push(...scanEnvExports(content, userId, sessionId, safePrefixes));

  // 3. Env var reference scanning (curl ... $API_KEY)
  violations.push(...scanEnvVarReferences(content, userId, sessionId, safePrefixes));

  return violations;
}

/**
 * Quick boolean check — useful for fast path.
 */
export function containsCredentials(content: string): boolean {
  return CREDENTIAL_PATTERNS.some(({ pattern }) => pattern.test(content));
}
