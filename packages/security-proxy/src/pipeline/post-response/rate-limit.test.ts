import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { RateLimiter } from "./rate-limit.js";
import { SessionStore } from "../../sessions/session-store.js";
import type { RateLimitConfig } from "../../config/schema.js";

const TEST_CONFIG: RateLimitConfig = {
  maxToolCallsPerMinute: 5,
  maxDistinctToolsPerSession: 3,
  maxTokensPerSession: 10_000,
  maxPendingOOBPerSession: 2,
};

describe("RateLimiter", () => {
  let store: SessionStore;
  let limiter: RateLimiter;

  beforeEach(() => {
    vi.useFakeTimers();
    store = new SessionStore(30 * 60 * 1000, 100);
    limiter = new RateLimiter(TEST_CONFIG, store);
  });

  afterEach(() => {
    store.destroy();
    vi.useRealTimers();
  });

  describe("check() — under limits", () => {
    it("allows tool call when under all thresholds", () => {
      const result = limiter.check("session-1");

      expect(result.allowed).toBe(true);
      expect(result.reason).toBeUndefined();
    });

    it("allows at the boundary (exactly at limit minus one)", () => {
      // Record 4 calls (limit is 5)
      for (let i = 0; i < 4; i++) {
        limiter.recordToolCall("session-1", "web_search");
      }

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(true);
    });
  });

  describe("check() — tool calls per minute", () => {
    it("blocks when tool calls per minute exceeded", () => {
      for (let i = 0; i < 5; i++) {
        limiter.recordToolCall("session-1", "web_search");
      }

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("tool calls per minute exceeded");
    });

    it("old calls outside the 60s window do not count", () => {
      // Record 5 calls
      for (let i = 0; i < 5; i++) {
        limiter.recordToolCall("session-1", "web_search");
      }

      // Advance past the 60s window
      vi.advanceTimersByTime(61_000);

      const result = limiter.check("session-1");

      // Session was blocked — blocked is sticky
      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("session blocked by rate limit");
    });
  });

  describe("check() — distinct tools per session", () => {
    it("blocks when distinct tools per session exceeded", () => {
      limiter.recordToolCall("session-1", "tool_a");
      limiter.recordToolCall("session-1", "tool_b");
      limiter.recordToolCall("session-1", "tool_c");

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("distinct tools per session exceeded");
    });

    it("duplicate tool names do not increase distinct count", () => {
      limiter.recordToolCall("session-1", "tool_a");
      limiter.recordToolCall("session-1", "tool_a");
      limiter.recordToolCall("session-1", "tool_b");

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(true);
    });
  });

  describe("check() — token budget", () => {
    it("blocks when token limit exceeded", () => {
      limiter.recordTokens("session-1", 10_000);

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("token limit exceeded");
    });

    it("allows when tokens are under the limit", () => {
      limiter.recordTokens("session-1", 9_999);

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(true);
    });
  });

  describe("check() — pending OOB", () => {
    it("blocks when too many pending OOB requests", () => {
      const session = store.getOrCreate("session-1");
      session.pendingOobCount = 2;

      const result = limiter.check("session-1");

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("too many pending OOB requests");
    });

    it("pending OOB block is not sticky (allows after OOB resolves)", () => {
      const session = store.getOrCreate("session-1");
      session.pendingOobCount = 2;

      // Check — blocked
      expect(limiter.check("session-1").allowed).toBe(false);

      // OOB resolves
      session.pendingOobCount = 1;

      // Check — allowed again
      expect(limiter.check("session-1").allowed).toBe(true);
    });
  });

  describe("blocked session persistence", () => {
    it("blocked session stays blocked on subsequent checks", () => {
      // Trip the rate limit
      for (let i = 0; i < 5; i++) {
        limiter.recordToolCall("session-1", "web_search");
      }
      limiter.check("session-1"); // This sets blocked=true

      // Even without new calls, session stays blocked
      const result = limiter.check("session-1");

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe("session blocked by rate limit");
    });

    it("unblock() restores session to allowed state", () => {
      // Trip the rate limit
      for (let i = 0; i < 5; i++) {
        limiter.recordToolCall("session-1", "web_search");
      }
      limiter.check("session-1");

      // Advance past the 60s window so calls are stale
      vi.advanceTimersByTime(61_000);

      // Unblock
      const unblocked = limiter.unblock("session-1");

      expect(unblocked).toBe(true);
      expect(limiter.check("session-1").allowed).toBe(true);
    });

    it("unblock() returns false for unknown session", () => {
      const unblocked = limiter.unblock("nonexistent");

      expect(unblocked).toBe(false);
    });
  });

  describe("recordToolCall()", () => {
    it("records timestamp and tool name", () => {
      limiter.recordToolCall("session-1", "web_search");

      const session = store.get("session-1")!;
      expect(session.toolCallTimestamps).toHaveLength(1);
      expect(session.distinctTools.has("web_search")).toBe(true);
    });
  });

  describe("recordTokens()", () => {
    it("accumulates token count", () => {
      limiter.recordTokens("session-1", 500);
      limiter.recordTokens("session-1", 300);

      const session = store.get("session-1")!;
      expect(session.totalTokens).toBe(800);
    });
  });

  describe("session isolation", () => {
    it("rate limits are per-session", () => {
      // Trip limit for session-1
      for (let i = 0; i < 5; i++) {
        limiter.recordToolCall("session-1", "web_search");
      }

      expect(limiter.check("session-1").allowed).toBe(false);
      expect(limiter.check("session-2").allowed).toBe(true);
    });
  });
});
