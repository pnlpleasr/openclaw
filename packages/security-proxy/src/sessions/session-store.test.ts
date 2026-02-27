import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { SessionStore } from "./session-store.js";

describe("SessionStore", () => {
  let store: SessionStore;

  beforeEach(() => {
    vi.useFakeTimers();
    // Short TTL (5 seconds) and small max for testing
    store = new SessionStore(5_000, 3);
  });

  afterEach(() => {
    store.destroy();
    vi.useRealTimers();
  });

  describe("getOrCreate()", () => {
    it("creates a new session on first access", () => {
      const session = store.getOrCreate("session-1");

      expect(session).toBeDefined();
      expect(session.toolCallTimestamps).toEqual([]);
      expect(session.distinctTools.size).toBe(0);
      expect(session.totalTokens).toBe(0);
      expect(session.pendingOobCount).toBe(0);
      expect(session.blocked).toBe(false);
    });

    it("returns existing session on subsequent access", () => {
      const first = store.getOrCreate("session-1");
      first.totalTokens = 42;

      const second = store.getOrCreate("session-1");

      expect(second.totalTokens).toBe(42);
      expect(second).toBe(first); // Same reference
    });

    it("updates lastActivityAt on access", () => {
      const session = store.getOrCreate("session-1");
      const created = session.lastActivityAt;

      vi.advanceTimersByTime(1_000);
      store.getOrCreate("session-1");

      expect(session.lastActivityAt).toBe(created + 1_000);
    });
  });

  describe("get()", () => {
    it("returns session if it exists", () => {
      store.getOrCreate("session-1");
      const session = store.get("session-1");

      expect(session).toBeDefined();
    });

    it("returns undefined for unknown session", () => {
      const session = store.get("nonexistent");

      expect(session).toBeUndefined();
    });
  });

  describe("kill()", () => {
    it("removes a session immediately", () => {
      store.getOrCreate("session-1");
      const removed = store.kill("session-1");

      expect(removed).toBe(true);
      expect(store.get("session-1")).toBeUndefined();
    });

    it("returns false for unknown session", () => {
      const removed = store.kill("nonexistent");

      expect(removed).toBe(false);
    });
  });

  describe("list()", () => {
    it("returns all active sessions", () => {
      store.getOrCreate("session-1");
      store.getOrCreate("session-2");

      const sessions = store.list();

      expect(sessions).toHaveLength(2);
      expect(sessions.map((s) => s.id).sort()).toEqual([
        "session-1",
        "session-2",
      ]);
    });

    it("returns empty array when no sessions", () => {
      expect(store.list()).toHaveLength(0);
    });
  });

  describe("TTL expiration", () => {
    it("sweep removes expired sessions", () => {
      store.getOrCreate("session-1");

      // Advance past TTL
      vi.advanceTimersByTime(6_000);

      const removed = store.sweep();

      expect(removed).toBe(1);
      expect(store.get("session-1")).toBeUndefined();
    });

    it("sweep keeps active sessions", () => {
      store.getOrCreate("session-1");

      // Advance less than TTL
      vi.advanceTimersByTime(3_000);

      const removed = store.sweep();

      expect(removed).toBe(0);
      expect(store.get("session-1")).toBeDefined();
    });

    it("sweep removes only expired sessions from a mix", () => {
      store.getOrCreate("old-session");

      vi.advanceTimersByTime(4_000);
      store.getOrCreate("new-session");

      // Now old-session is 4s old, new-session is 0s old
      // Advance 2 more seconds -> old = 6s (expired), new = 2s (alive)
      vi.advanceTimersByTime(2_000);

      const removed = store.sweep();

      expect(removed).toBe(1);
      expect(store.get("old-session")).toBeUndefined();
      expect(store.get("new-session")).toBeDefined();
    });

    it("periodic sweep runs automatically", () => {
      store.getOrCreate("session-1");

      // Advance past TTL and past the sweep interval (60s)
      vi.advanceTimersByTime(65_000);

      // The automatic sweep should have removed the expired session
      expect(store.get("session-1")).toBeUndefined();
    });
  });

  describe("max session limit", () => {
    it("evicts oldest session when max is reached", () => {
      store.getOrCreate("session-1");
      vi.advanceTimersByTime(100);
      store.getOrCreate("session-2");
      vi.advanceTimersByTime(100);
      store.getOrCreate("session-3");

      // Store is at max (3). Adding a 4th should evict session-1 (oldest).
      vi.advanceTimersByTime(100);
      store.getOrCreate("session-4");

      expect(store.size).toBe(3);
      expect(store.get("session-1")).toBeUndefined();
      expect(store.get("session-4")).toBeDefined();
    });
  });

  describe("session metrics mutation", () => {
    it("tracks tool call timestamps", () => {
      const session = store.getOrCreate("session-1");
      session.toolCallTimestamps.push(Date.now());

      expect(session.toolCallTimestamps).toHaveLength(1);
    });

    it("tracks distinct tools", () => {
      const session = store.getOrCreate("session-1");
      session.distinctTools.add("web_search");
      session.distinctTools.add("read_file");
      session.distinctTools.add("web_search"); // Duplicate

      expect(session.distinctTools.size).toBe(2);
    });

    it("tracks total tokens", () => {
      const session = store.getOrCreate("session-1");
      session.totalTokens += 500;
      session.totalTokens += 300;

      expect(session.totalTokens).toBe(800);
    });

    it("tracks pending OOB count", () => {
      const session = store.getOrCreate("session-1");
      session.pendingOobCount = 2;

      expect(session.pendingOobCount).toBe(2);
    });

    it("tracks blocked state", () => {
      const session = store.getOrCreate("session-1");
      session.blocked = true;

      const retrieved = store.getOrCreate("session-1");
      expect(retrieved.blocked).toBe(true);
    });
  });

  describe("destroy()", () => {
    it("clears all sessions and stops sweep timer", () => {
      store.getOrCreate("session-1");
      store.getOrCreate("session-2");

      store.destroy();

      expect(store.size).toBe(0);
    });
  });
});
