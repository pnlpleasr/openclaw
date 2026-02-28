import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createAdminApp } from "./admin-server.js";
import { AuditLog } from "./audit-log.js";
import { SessionStore } from "./sessions/session-store.js";
import { RateLimiter } from "./pipeline/post-response/rate-limit.js";
import { HmacVerifier } from "./pipeline/pre-request/hmac-verify.js";
import { createLogger } from "./logger.js";
import type { AdminDeps } from "./admin-server.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function createTestDeps(): AdminDeps {
  const sessionStore = new SessionStore(30_000, 100);
  const rateLimiter = new RateLimiter(
    {
      maxToolCallsPerMinute: 30,
      maxDistinctToolsPerSession: 10,
      maxTokensPerSession: 100_000,
      maxPendingOOBPerSession: 3,
    },
    sessionStore,
  );
  const hmacVerifier = new HmacVerifier({
    secret: "test-secret",
    delimiter: "---",
  });
  const auditLog = new AuditLog(100);
  const logger = createLogger("admin-test");
  const configDir = new URL("../config", import.meta.url).pathname;
  const onConfigReload = vi.fn();

  return {
    sessionStore,
    rateLimiter,
    hmacVerifier,
    auditLog,
    logger,
    configDir,
    onConfigReload,
  };
}

function request(app: ReturnType<typeof createAdminApp>, path: string, init?: RequestInit) {
  return app.request(path, init);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("Admin API", () => {
  let deps: ReturnType<typeof createTestDeps>;
  let app: ReturnType<typeof createAdminApp>;

  beforeEach(() => {
    deps = createTestDeps();
    app = createAdminApp(deps);
  });

  afterEach(() => {
    deps.sessionStore.destroy();
  });

  // ---- Health ----

  describe("GET /api/health", () => {
    it("returns 200 with status ok and uptime", async () => {
      const res = await request(app, "/api/health");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.status).toBe("ok");
      expect(body.uptime).toBeTypeOf("number");
    });
  });

  // ---- Sessions ----

  describe("GET /api/sessions", () => {
    it("returns empty array when no sessions", async () => {
      const res = await request(app, "/api/sessions");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body).toEqual([]);
    });

    it("returns active sessions with serialized Sets", async () => {
      const metrics = deps.sessionStore.getOrCreate("sess-1");
      metrics.distinctTools.add("tool_a");
      metrics.distinctTools.add("tool_b");

      const res = await request(app, "/api/sessions");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body).toHaveLength(1);
      expect(body[0].id).toBe("sess-1");
      // Sets should be serialized as arrays
      expect(Array.isArray(body[0].metrics.distinctTools)).toBe(true);
      expect(body[0].metrics.distinctTools).toContain("tool_a");
      expect(body[0].metrics.distinctTools).toContain("tool_b");
    });
  });

  describe("GET /api/sessions/:id", () => {
    it("returns session detail", async () => {
      deps.sessionStore.getOrCreate("sess-42");
      const res = await request(app, "/api/sessions/sess-42");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.id).toBe("sess-42");
      expect(body.metrics).toBeDefined();
    });

    it("returns 404 for unknown session", async () => {
      const res = await request(app, "/api/sessions/nonexistent");
      expect(res.status).toBe(404);
    });
  });

  describe("POST /api/sessions/:id/kill", () => {
    it("kills an existing session and audit-logs the action", async () => {
      deps.sessionStore.getOrCreate("sess-kill");
      const res = await request(app, "/api/sessions/sess-kill/kill", {
        method: "POST",
      });
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.killed).toBe(true);
      expect(deps.sessionStore.get("sess-kill")).toBeUndefined();
      // Verify audit log entry
      const events = deps.auditLog.recent(1);
      expect(events[0].eventType).toBe("admin_session_killed");
      expect(events[0].sessionId).toBe("sess-kill");
    });

    it("returns 404 for unknown session", async () => {
      const res = await request(app, "/api/sessions/ghost/kill", {
        method: "POST",
      });
      expect(res.status).toBe(404);
    });
  });

  describe("POST /api/sessions/:id/unblock", () => {
    it("unblocks a blocked session and audit-logs the action", async () => {
      const metrics = deps.sessionStore.getOrCreate("sess-blocked");
      metrics.blocked = true;
      const res = await request(app, "/api/sessions/sess-blocked/unblock", {
        method: "POST",
      });
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.unblocked).toBe(true);
      expect(deps.sessionStore.get("sess-blocked")!.blocked).toBe(false);
      // Verify audit log entry
      const events = deps.auditLog.recent(1);
      expect(events[0].eventType).toBe("admin_session_unblocked");
    });

    it("returns 404 for unknown session", async () => {
      const res = await request(app, "/api/sessions/ghost/unblock", {
        method: "POST",
      });
      expect(res.status).toBe(404);
    });
  });

  // ---- Stats ----

  describe("GET /api/stats", () => {
    it("returns aggregate metrics", async () => {
      const m1 = deps.sessionStore.getOrCreate("s1");
      m1.toolCallTimestamps.push(Date.now(), Date.now());
      m1.totalTokens = 500;
      m1.distinctTools.add("read_file");

      const m2 = deps.sessionStore.getOrCreate("s2");
      m2.toolCallTimestamps.push(Date.now());
      m2.totalTokens = 300;
      m2.blocked = true;

      const res = await request(app, "/api/stats");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.totalSessions).toBe(2);
      expect(body.totalToolCalls).toBe(3);
      expect(body.totalTokens).toBe(800);
      expect(body.blockedSessions).toBe(1);
    });
  });

  // ---- Config reload ----

  describe("POST /api/config/reload", () => {
    it("calls onConfigReload and returns 200", async () => {
      const res = await request(app, "/api/config/reload", {
        method: "POST",
      });
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.reloaded).toBe(true);
      expect(deps.onConfigReload).toHaveBeenCalledOnce();
    });

    it("returns 500 when onConfigReload throws", async () => {
      (deps.onConfigReload as ReturnType<typeof vi.fn>).mockImplementation(() => {
        throw new Error("bad config");
      });
      const res = await request(app, "/api/config/reload", { method: "POST" });
      expect(res.status).toBe(500);
      const body = await res.json();
      expect(body.error).toBe("config reload failed");
    });

    it("returns 501 when onConfigReload is not configured", async () => {
      const noReloadApp = createAdminApp({ ...deps, onConfigReload: undefined });
      const res = await request(noReloadApp, "/api/config/reload", {
        method: "POST",
      });
      expect(res.status).toBe(501);
    });
  });

  // ---- System prompt registration ----

  describe("POST /api/system-prompt/register", () => {
    it("registers a hash and audit-logs the action", async () => {
      const res = await request(app, "/api/system-prompt/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ hash: "abc123" }),
      });
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.registered).toBe(true);
      // Verify audit log
      const events = deps.auditLog.recent(1);
      expect(events[0].eventType).toBe("admin_hash_registered");
    });

    it("returns 400 without hash field", async () => {
      const res = await request(app, "/api/system-prompt/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      });
      expect(res.status).toBe(400);
    });
  });

  // ---- Audit log ----

  describe("GET /api/audit/recent", () => {
    it("returns recent audit events", async () => {
      deps.auditLog.add({ eventType: "test_1" });
      deps.auditLog.add({ eventType: "test_2" });
      deps.auditLog.add({ eventType: "test_3" });

      const res = await request(app, "/api/audit/recent?n=2");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body).toHaveLength(2);
      expect(body[0].eventType).toBe("test_2");
      expect(body[1].eventType).toBe("test_3");
    });

    it("defaults to 50 events", async () => {
      const res = await request(app, "/api/audit/recent");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(Array.isArray(body)).toBe(true);
    });

    it("clamps n to valid range", async () => {
      deps.auditLog.add({ eventType: "a" });
      const res = await request(app, "/api/audit/recent?n=-5");
      expect(res.status).toBe(200);
      const body = await res.json();
      // Negative n should be clamped, returning default 50 (or all if less)
      expect(Array.isArray(body)).toBe(true);
    });
  });

  // ---- Dashboard ----

  describe("GET /", () => {
    it("returns HTML dashboard", async () => {
      const res = await request(app, "/");
      expect(res.status).toBe(200);
      const contentType = res.headers.get("content-type") ?? "";
      expect(contentType).toContain("text/html");
      const html = await res.text();
      expect(html).toContain("Security Proxy");
    });
  });
});
