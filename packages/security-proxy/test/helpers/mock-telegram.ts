/**
 * Mock Telegram OOB channel for integration tests.
 *
 * In-memory mock implementing the OobChannel interface. Captures
 * confirmation requests and allows programmatic approval/denial.
 */

import type { OobChannel, OobConfirmationRequest, OobConfirmationResult } from "../../src/oob/channel.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type PendingConfirmation = {
  request: OobConfirmationRequest;
  resolve: (result: OobConfirmationResult) => void;
};

export type MockTelegramChannel = OobChannel & {
  /** All confirmation requests received so far */
  getRequests: () => OobConfirmationRequest[];
  /** Approve the pending request with the given requestId */
  approve: (requestId: string, respondedBy?: string) => void;
  /** Deny the pending request with the given requestId */
  deny: (requestId: string, respondedBy?: string) => void;
  /** Returns the number of currently pending (unanswered) requests */
  pendingCount: () => number;
  /** Reset all state */
  reset: () => void;
  /** Configure auto-response mode: every new request is automatically approved/denied */
  setAutoResponse: (mode: "approve" | "deny" | "none") => void;
};

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

export function createMockTelegramChannel(): MockTelegramChannel {
  const requests: OobConfirmationRequest[] = [];
  const pending = new Map<string, PendingConfirmation>();
  let autoMode: "approve" | "deny" | "none" = "none";

  function respondTo(
    requestId: string,
    approved: boolean,
    respondedBy?: string,
  ): void {
    const entry = pending.get(requestId);
    if (!entry) {
      throw new Error(`No pending request with id: ${requestId}`);
    }
    entry.resolve({
      approved,
      respondedBy: respondedBy ?? "mock-telegram",
      respondedAt: Date.now(),
    });
    pending.delete(requestId);
  }

  return {
    async sendConfirmation(request: OobConfirmationRequest): Promise<void> {
      requests.push(request);
      // If auto-mode, resolve immediately via waitForResponse's pending entry
      // (the entry is created in waitForResponse, which is called after sendConfirmation)
    },

    async waitForResponse(
      requestId: string,
      timeoutMs: number,
    ): Promise<OobConfirmationResult> {
      // Auto-response: resolve immediately
      if (autoMode !== "none") {
        return {
          approved: autoMode === "approve",
          respondedBy: `mock-telegram-auto-${autoMode}`,
          respondedAt: Date.now(),
        };
      }

      // Manual mode: wait for approve()/deny() call or timeout
      return new Promise<OobConfirmationResult>((resolve) => {
        const entry: PendingConfirmation = {
          request: requests.find((r) => r.requestId === requestId)!,
          resolve,
        };
        pending.set(requestId, entry);

        // Timeout safety net
        setTimeout(() => {
          if (pending.has(requestId)) {
            pending.delete(requestId);
            resolve({
              approved: false,
              respondedBy: "mock-telegram-timeout",
              respondedAt: Date.now(),
            });
          }
        }, timeoutMs);
      });
    },

    destroy(): void {
      // Reject all pending requests
      for (const [id, entry] of pending) {
        entry.resolve({
          approved: false,
          respondedBy: "mock-telegram-destroyed",
        });
        pending.delete(id);
      }
    },

    getRequests: () => [...requests],
    approve: (requestId, respondedBy) =>
      respondTo(requestId, true, respondedBy),
    deny: (requestId, respondedBy) =>
      respondTo(requestId, false, respondedBy),
    pendingCount: () => pending.size,
    reset: () => {
      requests.length = 0;
      pending.clear();
      autoMode = "none";
    },
    setAutoResponse: (mode) => {
      autoMode = mode;
    },
  };
}
