/**
 * Admin API server for the security proxy.
 *
 * Runs on a separate port (default 9998) and exposes endpoints for:
 * - Health checks
 * - Session inspection, kill, and unblock
 * - Aggregate stats
 * - Config hot-reload
 * - HMAC system prompt registration
 * - Audit log retrieval
 * - Minimal HTML dashboard
 */

import { Hono } from "hono";
import type { SessionStore, SessionMetrics } from "./sessions/session-store.js";
import type { RateLimiter } from "./pipeline/post-response/rate-limit.js";
import type { HmacVerifier } from "./pipeline/pre-request/hmac-verify.js";
import type { AuditLog } from "./audit-log.js";
import type { createLogger } from "./logger.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type AdminDeps = {
  sessionStore: SessionStore;
  rateLimiter: RateLimiter;
  hmacVerifier: HmacVerifier;
  auditLog: AuditLog;
  logger: ReturnType<typeof createLogger>;
  configDir: string;
  onConfigReload?: (configDir: string) => void;
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Convert SessionMetrics to a JSON-safe shape.
 * Sets are serialized as arrays; timestamps stay as-is.
 */
function serializeMetrics(
  metrics: SessionMetrics,
): Record<string, unknown> {
  return {
    ...metrics,
    distinctTools: [...metrics.distinctTools],
  };
}

// ---------------------------------------------------------------------------
// Admin App Factory
// ---------------------------------------------------------------------------

export function createAdminApp(deps: AdminDeps) {
  const app = new Hono();

  // Global error handler — log and return structured JSON
  app.onError((err, c) => {
    deps.logger.error("Admin API unhandled error", {
      error: err instanceof Error ? err.message : String(err),
      path: c.req.path,
    });
    return c.json({ error: "internal server error" }, 500);
  });

  // ---- Health ----

  app.get("/api/health", (c) =>
    c.json({ status: "ok", uptime: process.uptime() }),
  );

  // ---- Sessions ----

  app.get("/api/sessions", (c) => {
    const sessions = deps.sessionStore.list().map((s) => ({
      id: s.id,
      metrics: serializeMetrics(s.metrics),
    }));
    return c.json(sessions);
  });

  app.get("/api/sessions/:id", (c) => {
    const id = c.req.param("id");
    const metrics = deps.sessionStore.get(id);
    if (!metrics) return c.json({ error: "session not found" }, 404);
    return c.json({ id, metrics: serializeMetrics(metrics) });
  });

  app.post("/api/sessions/:id/kill", (c) => {
    const id = c.req.param("id");
    const existed = deps.sessionStore.get(id);
    if (!existed) return c.json({ error: "session not found" }, 404);
    deps.sessionStore.kill(id);
    deps.auditLog.add({ eventType: "admin_session_killed", sessionId: id });
    return c.json({ killed: true, sessionId: id });
  });

  app.post("/api/sessions/:id/unblock", (c) => {
    const id = c.req.param("id");
    const success = deps.rateLimiter.unblock(id);
    if (!success) return c.json({ error: "session not found" }, 404);
    deps.auditLog.add({ eventType: "admin_session_unblocked", sessionId: id });
    return c.json({ unblocked: true, sessionId: id });
  });

  // ---- Stats ----

  app.get("/api/stats", (c) => {
    const sessions = deps.sessionStore.list();
    let totalToolCalls = 0;
    let totalTokens = 0;
    let blockedSessions = 0;

    for (const { metrics } of sessions) {
      totalToolCalls += metrics.toolCallTimestamps.length;
      totalTokens += metrics.totalTokens;
      if (metrics.blocked) blockedSessions++;
    }

    return c.json({
      totalSessions: sessions.length,
      totalToolCalls,
      totalTokens,
      blockedSessions,
    });
  });

  // ---- Config reload ----

  app.post("/api/config/reload", (c) => {
    if (!deps.onConfigReload) {
      return c.json({ error: "config reload not configured" }, 501);
    }
    try {
      deps.onConfigReload(deps.configDir);
      deps.auditLog.add({ eventType: "admin_config_reloaded" });
      return c.json({ reloaded: true });
    } catch (err) {
      deps.logger.error("Admin API config reload failed", {
        error: err instanceof Error ? err.message : String(err),
      });
      return c.json({ error: "config reload failed" }, 500);
    }
  });

  // ---- System prompt registration ----

  app.post("/api/system-prompt/register", async (c) => {
    let body: Record<string, unknown>;
    try {
      body = await c.req.json();
    } catch (err) {
      deps.logger.warn("Failed to parse system-prompt register request", {
        error: err instanceof Error ? err.message : String(err),
      });
      return c.json({ error: "invalid request body" }, 400);
    }

    if (typeof body.hash !== "string" || !body.hash) {
      return c.json({ error: "missing 'hash' field" }, 400);
    }

    deps.hmacVerifier.registerHash(body.hash);
    deps.auditLog.add({ eventType: "admin_hash_registered" });
    return c.json({ registered: true });
  });

  // ---- Audit log ----

  app.get("/api/audit/recent", (c) => {
    const nParam = c.req.query("n");
    const n = nParam ? parseInt(nParam, 10) : 50;
    const bounded = isNaN(n) || n < 1 ? 50 : Math.min(n, 1000);
    return c.json(deps.auditLog.recent(bounded));
  });

  // ---- Dashboard ----

  app.get("/", (c) => c.html(dashboardHtml()));

  return app;
}

// ---------------------------------------------------------------------------
// Dashboard HTML
// ---------------------------------------------------------------------------

function dashboardHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Security Proxy Dashboard</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f1117; color: #e1e4e8; padding: 2rem; }
    h1 { font-size: 1.5rem; margin-bottom: 1.5rem; color: #58a6ff; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
    .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.25rem; }
    .card h2 { font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; color: #8b949e; margin-bottom: 0.5rem; }
    .card .value { font-size: 2rem; font-weight: 700; }
    .card .value.ok { color: #3fb950; }
    .card .value.warn { color: #d29922; }
    .card .value.error { color: #f85149; }
    #log { background: #0d1117; border: 1px solid #21262d; border-radius: 8px; padding: 1rem; max-height: 300px; overflow-y: auto; font-family: monospace; font-size: 0.8rem; line-height: 1.5; }
    .log-entry { border-bottom: 1px solid #161b22; padding: 0.25rem 0; }
    .log-ts { color: #8b949e; }
    .log-type { color: #58a6ff; }
    .log-session { color: #8b949e; }
    .log-rule { color: #d29922; }
    .refresh-bar { display: flex; gap: 0.5rem; align-items: center; margin-bottom: 1.5rem; }
    button { background: #21262d; color: #c9d1d9; border: 1px solid #30363d; padding: 0.35rem 0.75rem; border-radius: 6px; cursor: pointer; font-size: 0.8rem; }
    button:hover { background: #30363d; }
  </style>
</head>
<body>
  <h1>Security Proxy Dashboard</h1>

  <div class="refresh-bar">
    <button onclick="refresh()">Refresh</button>
    <label><input type="checkbox" id="auto" checked> Auto-refresh (5s)</label>
  </div>

  <div class="grid">
    <div class="card"><h2>Status</h2><div class="value ok" id="status">--</div></div>
    <div class="card"><h2>Sessions</h2><div class="value" id="sessions">--</div></div>
    <div class="card"><h2>Tool Calls</h2><div class="value" id="toolCalls">--</div></div>
    <div class="card"><h2>Blocked</h2><div class="value" id="blocked">--</div></div>
  </div>

  <h2 style="margin-bottom:0.5rem;color:#8b949e;font-size:0.85rem;text-transform:uppercase;letter-spacing:0.05em">Recent Audit Events</h2>
  <div id="log">Loading...</div>

  <script>
    function setText(id, text) {
      document.getElementById(id).textContent = text;
    }

    function renderLogEntry(e) {
      var row = document.createElement('div');
      row.className = 'log-entry';

      var ts = document.createElement('span');
      ts.className = 'log-ts';
      ts.textContent = new Date(e.timestamp).toLocaleTimeString() + ' ';
      row.appendChild(ts);

      var type = document.createElement('span');
      type.className = 'log-type';
      type.textContent = e.eventType;
      row.appendChild(type);

      if (e.sessionId) {
        var sess = document.createElement('span');
        sess.className = 'log-session';
        sess.textContent = ' session=' + e.sessionId;
        row.appendChild(sess);
      }

      if (e.matchedRule) {
        var rule = document.createElement('span');
        rule.className = 'log-rule';
        rule.textContent = ' ' + e.matchedRule;
        row.appendChild(rule);
      }

      return row;
    }

    async function refresh() {
      try {
        var results = await Promise.all([
          fetch('/api/health').then(function(r) { return r.json(); }),
          fetch('/api/stats').then(function(r) { return r.json(); }),
          fetch('/api/audit/recent?n=20').then(function(r) { return r.json(); }),
        ]);
        var health = results[0], stats = results[1], audit = results[2];

        setText('status', health.status);
        setText('sessions', String(stats.totalSessions));
        setText('toolCalls', String(stats.totalToolCalls));

        var blockedEl = document.getElementById('blocked');
        blockedEl.textContent = String(stats.blockedSessions);
        blockedEl.className = 'value ' + (stats.blockedSessions > 0 ? 'warn' : 'ok');

        var logEl = document.getElementById('log');
        logEl.textContent = '';

        if (audit.length === 0) {
          var empty = document.createElement('div');
          empty.style.color = '#8b949e';
          empty.textContent = 'No events yet';
          logEl.appendChild(empty);
        } else {
          var reversed = audit.slice().reverse();
          reversed.forEach(function(e) {
            logEl.appendChild(renderLogEntry(e));
          });
        }
      } catch (err) {
        var statusEl = document.getElementById('status');
        statusEl.textContent = 'error';
        statusEl.className = 'value error';
      }
    }
    refresh();
    setInterval(function() { if (document.getElementById('auto').checked) refresh(); }, 5000);
  </script>
</body>
</html>`;
}
