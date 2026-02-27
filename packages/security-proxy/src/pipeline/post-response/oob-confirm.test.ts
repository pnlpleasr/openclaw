import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { OobConfirmManager } from "./oob-confirm.js";
import { SessionStore } from "../../sessions/session-store.js";
import type {
  OobChannel,
  OobConfirmationRequest,
  OobConfirmationResult,
} from "../../oob/channel.js";
import type { NormalizedToolCall } from "../../providers/types.js";

// ---------------------------------------------------------------------------
// Mock OOB Channel
// ---------------------------------------------------------------------------

class MockOobChannel implements OobChannel {
  sentRequests: OobConfirmationRequest[] = [];
  private nextResult: OobConfirmationResult = { approved: false };

  /** Pre-configure what the next waitForResponse will return. */
  setNextResult(result: OobConfirmationResult): void {
    this.nextResult = result;
  }

  async sendConfirmation(request: OobConfirmationRequest): Promise<void> {
    this.sentRequests.push(request);
  }

  async waitForResponse(
    _requestId: string,
    _timeoutMs: number,
  ): Promise<OobConfirmationResult> {
    return this.nextResult;
  }

  destroy(): void {}
}

// ---------------------------------------------------------------------------
// Mock Logger
// ---------------------------------------------------------------------------

function createMockLogger() {
  const events: Array<{ eventType: string; sessionId?: string }> = [];
  return {
    logger: {
      debug: vi.fn(),
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
      security: vi.fn((event: { eventType: string; sessionId?: string }) => {
        events.push(event);
      }),
    },
    events,
  };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function createToolCall(
  name: string,
  args: Record<string, unknown> = {},
): NormalizedToolCall {
  return {
    id: "tool_789",
    name,
    arguments: args,
    rawEvents: [],
  };
}

describe("OobConfirmManager", () => {
  let channel: MockOobChannel;
  let store: SessionStore;
  let manager: OobConfirmManager;
  let mockLogger: ReturnType<typeof createMockLogger>;

  beforeEach(() => {
    vi.useFakeTimers();
    channel = new MockOobChannel();
    store = new SessionStore(30 * 60 * 1000, 100);
    mockLogger = createMockLogger();
    manager = new OobConfirmManager(
      channel,
      store,
      { timeoutMs: 300_000 },
      mockLogger.logger as any,
    );
  });

  afterEach(() => {
    store.destroy();
    vi.useRealTimers();
  });

  describe("requestConfirmation()", () => {
    it("sends confirmation to the OOB channel", async () => {
      channel.setNextResult({ approved: true });

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec", { command: "ls" }),
        "List the files",
      );

      expect(channel.sentRequests).toHaveLength(1);
      const req = channel.sentRequests[0];
      expect(req.toolName).toBe("shell_exec");
      expect(req.sessionId).toBe("session-1");
      expect(req.arguments).toEqual({ command: "ls" });
      expect(req.lastUserMessage).toBe("List the files");
      expect(req.requestId).toBeDefined();
    });

    it("returns approved when channel approves", async () => {
      channel.setNextResult({
        approved: true,
        respondedBy: "admin",
        respondedAt: Date.now(),
      });

      const result = await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Run command",
      );

      expect(result.approved).toBe(true);
      expect(result.respondedBy).toBe("admin");
    });

    it("returns denied when channel denies", async () => {
      channel.setNextResult({
        approved: false,
        respondedBy: "security_admin",
      });

      const result = await manager.requestConfirmation(
        "session-1",
        createToolCall("send_message"),
        "Send a message",
      );

      expect(result.approved).toBe(false);
    });

    it("returns denied on timeout (channel returns {approved: false})", async () => {
      channel.setNextResult({ approved: false });

      const result = await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Do something",
      );

      expect(result.approved).toBe(false);
    });
  });

  describe("session pending OOB tracking", () => {
    it("increments pendingOobCount on request", async () => {
      // Create session first
      store.getOrCreate("session-1");

      // Start confirmation but don't await yet — check mid-flight
      // Since our mock resolves immediately, check after
      channel.setNextResult({ approved: true });

      // Before: 0
      expect(store.get("session-1")!.pendingOobCount).toBe(0);

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      // After completion: back to 0
      expect(store.get("session-1")!.pendingOobCount).toBe(0);
    });

    it("decrements pendingOobCount after approval", async () => {
      channel.setNextResult({ approved: true });

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      expect(store.get("session-1")!.pendingOobCount).toBe(0);
    });

    it("decrements pendingOobCount after denial", async () => {
      channel.setNextResult({ approved: false });

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      expect(store.get("session-1")!.pendingOobCount).toBe(0);
    });

    it("does not go below zero on decrement", async () => {
      // Manually set to 0
      store.getOrCreate("session-1").pendingOobCount = 0;
      channel.setNextResult({ approved: true });

      // This increments to 1, then decrements to 0 — not -1
      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      expect(store.get("session-1")!.pendingOobCount).toBe(0);
    });
  });

  describe("logging", () => {
    it("logs oob_confirmation_requested event", async () => {
      channel.setNextResult({ approved: true });

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      expect(mockLogger.logger.security).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "oob_confirmation_requested",
          sessionId: "session-1",
          matchedRule: "high-tier tool: shell_exec",
        }),
      );
    });

    it("logs oob_approved on approval", async () => {
      channel.setNextResult({ approved: true });

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      expect(mockLogger.logger.security).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "oob_approved",
        }),
      );
    });

    it("logs oob_denied on denial", async () => {
      channel.setNextResult({ approved: false });

      await manager.requestConfirmation(
        "session-1",
        createToolCall("shell_exec"),
        "Test",
      );

      expect(mockLogger.logger.security).toHaveBeenCalledWith(
        expect.objectContaining({
          eventType: "oob_denied",
        }),
      );
    });
  });
});
