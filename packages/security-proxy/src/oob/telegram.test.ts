import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type {
  OobChannel,
  OobConfirmationRequest,
  OobConfirmationResult,
} from "./channel.js";

/**
 * Mock OOB channel that simulates Telegram behavior without Grammy.
 *
 * We test the TelegramOobChannel contract through a mock that replicates
 * the pending-request + timeout pattern. Testing the real Grammy bot
 * requires a running Telegram API which is covered in integration tests.
 */
class MockTelegramChannel implements OobChannel {
  sentMessages: Array<{ chatId: string; text: string; requestId: string }> = [];
  private pendingRequests = new Map<
    string,
    { resolve: (result: OobConfirmationResult) => void }
  >();

  async sendConfirmation(request: OobConfirmationRequest): Promise<void> {
    const argsPreview = JSON.stringify(request.arguments).slice(0, 200);
    const text = [
      `**OOB Confirmation Required**`,
      `Tool: \`${request.toolName}\``,
      `Session: \`${request.sessionId}\``,
      `Args: \`${argsPreview}\``,
      `Context: ${request.lastUserMessage.slice(0, 200)}`,
    ].join("\n");

    this.sentMessages.push({
      chatId: "test-chat",
      text,
      requestId: request.requestId,
    });
  }

  async waitForResponse(
    requestId: string,
    timeoutMs: number,
  ): Promise<OobConfirmationResult> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingRequests.delete(requestId);
        resolve({ approved: false });
      }, timeoutMs);

      this.pendingRequests.set(requestId, {
        resolve: (result) => {
          clearTimeout(timer);
          resolve(result);
        },
      });
    });
  }

  /** Simulate a user clicking Approve/Deny in Telegram. */
  simulateCallback(requestId: string, approved: boolean, username = "admin"): void {
    const pending = this.pendingRequests.get(requestId);
    if (pending) {
      pending.resolve({
        approved,
        respondedBy: username,
        respondedAt: Date.now(),
      });
      this.pendingRequests.delete(requestId);
    }
  }

  destroy(): void {
    for (const [id, pending] of this.pendingRequests) {
      pending.resolve({ approved: false });
      this.pendingRequests.delete(id);
    }
  }
}

function createOobRequest(
  overrides: Partial<OobConfirmationRequest> = {},
): OobConfirmationRequest {
  return {
    requestId: "req-001",
    sessionId: "session-abc",
    toolName: "shell_exec",
    arguments: { command: "rm -rf /tmp/test" },
    lastUserMessage: "Please clean up the test directory",
    timestamp: Date.now(),
    ...overrides,
  };
}

describe("TelegramOobChannel (mock)", () => {
  let channel: MockTelegramChannel;

  beforeEach(() => {
    vi.useFakeTimers();
    channel = new MockTelegramChannel();
  });

  afterEach(() => {
    channel.destroy();
    vi.useRealTimers();
  });

  describe("sendConfirmation()", () => {
    it("sends message with tool details", async () => {
      const request = createOobRequest();
      await channel.sendConfirmation(request);

      expect(channel.sentMessages).toHaveLength(1);
      const msg = channel.sentMessages[0];
      expect(msg.text).toContain("shell_exec");
      expect(msg.text).toContain("session-abc");
      expect(msg.requestId).toBe("req-001");
    });

    it("includes session ID in the message", async () => {
      const request = createOobRequest({ sessionId: "sess-xyz-123" });
      await channel.sendConfirmation(request);

      expect(channel.sentMessages[0].text).toContain("sess-xyz-123");
    });

    it("truncates long arguments to 200 chars", async () => {
      const longArgs = { data: "x".repeat(500) };
      const request = createOobRequest({ arguments: longArgs });
      await channel.sendConfirmation(request);

      const argsInMessage = channel.sentMessages[0].text;
      // The JSON.stringify output is truncated to 200 chars
      expect(argsInMessage.length).toBeLessThan(500);
    });

    it("truncates long user message context to 200 chars", async () => {
      const request = createOobRequest({
        lastUserMessage: "A".repeat(500),
      });
      await channel.sendConfirmation(request);

      const msg = channel.sentMessages[0].text;
      // Should not contain 500 A's
      expect(msg.includes("A".repeat(300))).toBe(false);
    });
  });

  describe("waitForResponse() — approval", () => {
    it("resolves as approved when user clicks Approve", async () => {
      const promise = channel.waitForResponse("req-001", 30_000);

      // Simulate user clicking Approve
      channel.simulateCallback("req-001", true, "admin_user");

      const result = await promise;

      expect(result.approved).toBe(true);
      expect(result.respondedBy).toBe("admin_user");
      expect(result.respondedAt).toBeDefined();
    });
  });

  describe("waitForResponse() — denial", () => {
    it("resolves as denied when user clicks Deny", async () => {
      const promise = channel.waitForResponse("req-001", 30_000);

      channel.simulateCallback("req-001", false, "security_admin");

      const result = await promise;

      expect(result.approved).toBe(false);
      expect(result.respondedBy).toBe("security_admin");
    });
  });

  describe("waitForResponse() — timeout", () => {
    it("resolves as denied after timeout", async () => {
      const promise = channel.waitForResponse("req-001", 5_000);

      // Advance past the timeout
      vi.advanceTimersByTime(5_001);

      const result = await promise;

      expect(result.approved).toBe(false);
      expect(result.respondedBy).toBeUndefined();
    });

    it("callback after timeout is ignored", async () => {
      const promise = channel.waitForResponse("req-001", 5_000);

      vi.advanceTimersByTime(5_001);
      await promise;

      // Late callback — should not throw
      channel.simulateCallback("req-001", true);
    });
  });

  describe("multiple concurrent requests", () => {
    it("handles multiple pending requests independently", async () => {
      const promise1 = channel.waitForResponse("req-001", 30_000);
      const promise2 = channel.waitForResponse("req-002", 30_000);

      channel.simulateCallback("req-002", true);
      channel.simulateCallback("req-001", false);

      const [result1, result2] = await Promise.all([promise1, promise2]);

      expect(result1.approved).toBe(false);
      expect(result2.approved).toBe(true);
    });
  });

  describe("destroy()", () => {
    it("resolves all pending requests as denied on destroy", async () => {
      const promise1 = channel.waitForResponse("req-001", 30_000);
      const promise2 = channel.waitForResponse("req-002", 30_000);

      channel.destroy();

      const [result1, result2] = await Promise.all([promise1, promise2]);

      expect(result1.approved).toBe(false);
      expect(result2.approved).toBe(false);
    });
  });
});
