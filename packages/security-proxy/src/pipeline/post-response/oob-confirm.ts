import type { OobChannel } from "../../oob/channel.js";
import type { SessionStore } from "../../sessions/session-store.js";
import type { NormalizedToolCall } from "../../providers/types.js";
import type { createLogger } from "../../logger.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type OobConfirmConfig = {
  timeoutMs: number;
};

export type OobConfirmResult = {
  approved: boolean;
  respondedBy?: string;
};

// ---------------------------------------------------------------------------
// OobConfirmManager
// ---------------------------------------------------------------------------

export class OobConfirmManager {
  constructor(
    private channel: OobChannel,
    private sessionStore: SessionStore,
    private config: OobConfirmConfig,
    private logger: ReturnType<typeof createLogger>,
  ) {}

  /**
   * Request OOB confirmation for a high-tier tool call.
   *
   * Increments pending OOB count, sends confirmation to the channel,
   * waits for response (or timeout), then decrements and returns result.
   */
  async requestConfirmation(
    sessionId: string,
    toolCall: NormalizedToolCall,
    lastUserMessage: string,
  ): Promise<OobConfirmResult> {
    const requestId = crypto.randomUUID();
    const session = this.sessionStore.getOrCreate(sessionId);
    session.pendingOobCount++;

    this.logger.security({
      eventType: "oob_confirmation_requested",
      sessionId,
      matchedRule: `high-tier tool: ${toolCall.name}`,
    });

    await this.channel.sendConfirmation({
      requestId,
      sessionId,
      toolName: toolCall.name,
      arguments: toolCall.arguments,
      lastUserMessage,
      timestamp: Date.now(),
    });

    const result = await this.channel.waitForResponse(
      requestId,
      this.config.timeoutMs,
    );

    // Decrement pending count (re-fetch in case session was recreated)
    const currentSession = this.sessionStore.getOrCreate(sessionId);
    currentSession.pendingOobCount = Math.max(
      0,
      currentSession.pendingOobCount - 1,
    );

    this.logger.security({
      eventType: result.approved ? "oob_approved" : "oob_denied",
      sessionId,
      matchedRule: `tool: ${toolCall.name}`,
    });

    return {
      approved: result.approved,
      respondedBy: result.respondedBy,
    };
  }
}
