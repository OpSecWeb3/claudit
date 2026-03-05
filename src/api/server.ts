import express from "express";
import { createStore } from "./store.js";

const app = express();
app.use(express.json({ limit: "1mb" }));

const store = createStore();

// --- Auth middleware ---

function requireAuth(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): void {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return;
  }

  const token = auth.slice(7);
  if (!store.isValidApiKey(token)) {
    res.status(403).json({ error: "Invalid API key" });
    return;
  }

  next();
}

// --- Routes ---

// Health check (no auth)
app.get("/health", (_req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

// Get team policy
app.get("/policy/:team_id", requireAuth, (req, res) => {
  const policy = store.getPolicy(req.params.team_id as string);
  if (!policy) {
    res.status(404).json({ error: "No policy found for team" });
    return;
  }
  res.json(policy);
});

// Update team policy (admin endpoint)
app.put("/policy/:team_id", requireAuth, (req, res) => {
  try {
    const teamId = req.params.team_id as string;
    store.savePolicy(teamId, req.body);
    res.json({ status: "saved", team_id: teamId });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : "Invalid policy",
    });
  }
});

// Receive violation reports
app.post("/violations", requireAuth, (req, res) => {
  const { violations, context } = req.body;

  if (!Array.isArray(violations)) {
    res.status(400).json({ error: "violations must be an array" });
    return;
  }

  const count = store.recordViolations(violations, context);

  // Log critical violations for immediate visibility
  for (const v of violations) {
    if (v.severity === "critical") {
      console.log(
        `[CRITICAL] ${v.type} by ${v.user_id}: ${JSON.stringify(v.details)}`
      );
    }
  }

  res.json({ status: "recorded", count });
});

// Query violations (admin endpoint)
app.get("/violations", requireAuth, (req, res) => {
  const { team_id, user_id, type, severity, limit = "50", offset = "0" } = req.query;

  const results = store.queryViolations({
    team_id: team_id as string,
    user_id: user_id as string,
    type: type as string,
    severity: severity as string,
    limit: Number(limit),
    offset: Number(offset),
  });

  res.json(results);
});

// Register a new API key (bootstrap/admin)
app.post("/api-keys", (req, res) => {
  const adminKey = process.env.SAFETY_GUARD_ADMIN_KEY;
  const auth = req.headers.authorization?.slice(7);

  if (!adminKey || auth !== adminKey) {
    res.status(403).json({ error: "Admin key required" });
    return;
  }

  const { team_id, label } = req.body;
  if (!team_id) {
    res.status(400).json({ error: "team_id is required" });
    return;
  }

  const key = store.createApiKey(team_id, label || "default");
  res.json({ api_key: key, team_id });
});

// --- Start ---

const PORT = Number(process.env.SAFETY_GUARD_PORT || 3700);

app.listen(PORT, () => {
  console.log(`[safety-guard API] Listening on port ${PORT}`);
  console.log(`[safety-guard API] Store: SQLite`);
});

export default app;
