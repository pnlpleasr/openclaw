import type { SessionStore } from "../../sessions/session-store.js";
import type { RateLimitConfig } from "../../config/schema.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type RateLimitResult = {
  allowed: boolean;
  reason?: string;
};

// ---------------------------------------------------------------------------
// RateLimiter
// ---------------------------------------------------------------------------

export class RateLimiter {
  constructor(
    private config: RateLimitConfig,
    private sessionStore: SessionStore,
  ) {}

  /**
   * Check whether a tool call is allowed under rate limits.
   * Does NOT record the call — call recordToolCall() after approval.
   */
  check(sessionId: string): RateLimitResult {
    const session = this.sessionStore.getOrCreate(sessionId);

    // Already blocked — stay blocked
    if (session.blocked) {
      return { allowed: false, reason: "session blocked by rate limit" };
    }

    // Tool calls per minute
    const now = Date.now();
    const recentCalls = session.toolCallTimestamps.filter(
      (t) => now - t < 60_000,
    );
    if (recentCalls.length >= this.config.maxToolCallsPerMinute) {
      session.blocked = true;
      return { allowed: false, reason: "tool calls per minute exceeded" };
    }

    // Distinct tools per session
    if (session.distinctTools.size >= this.config.maxDistinctToolsPerSession) {
      session.blocked = true;
      return { allowed: false, reason: "distinct tools per session exceeded" };
    }

    // Token budget
    if (session.totalTokens >= this.config.maxTokensPerSession) {
      session.blocked = true;
      return { allowed: false, reason: "token limit exceeded" };
    }

    // Pending OOB — not sticky (can clear when OOB resolves)
    if (session.pendingOobCount >= this.config.maxPendingOOBPerSession) {
      return { allowed: false, reason: "too many pending OOB requests" };
    }

    return { allowed: true };
  }

  /** Record a tool call for rate tracking. */
  recordToolCall(sessionId: string, toolName: string): void {
    const session = this.sessionStore.getOrCreate(sessionId);
    session.toolCallTimestamps.push(Date.now());
    session.distinctTools.add(toolName);
  }

  /** Record token usage for rate tracking. */
  recordTokens(sessionId: string, tokens: number): void {
    const session = this.sessionStore.getOrCreate(sessionId);
    session.totalTokens += tokens;
  }

  /** Unblock a session (e.g., via admin API). */
  unblock(sessionId: string): boolean {
    const session = this.sessionStore.get(sessionId);
    if (!session) return false;
    session.blocked = false;
    return true;
  }
}
