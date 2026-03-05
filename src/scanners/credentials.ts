import type { Violation, Severity } from "../types.js";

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

/**
 * Scan a string for credentials. Returns violations for each match.
 */
export function scanForCredentials(
  content: string,
  userId: string,
  sessionId: string
): Violation[] {
  const violations: Violation[] = [];
  const seen = new Set<string>();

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

  return violations;
}

/**
 * Quick boolean check — useful for fast path.
 */
export function containsCredentials(content: string): boolean {
  return CREDENTIAL_PATTERNS.some(({ pattern }) => pattern.test(content));
}
