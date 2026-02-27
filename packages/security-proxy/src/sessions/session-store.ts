// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type SessionMetrics = {
  toolCallTimestamps: number[];
  distinctTools: Set<string>;
  totalTokens: number;
  pendingOobCount: number;
  blocked: boolean;
  createdAt: number;
  lastActivityAt: number;
};

// ---------------------------------------------------------------------------
// SessionStore
// ---------------------------------------------------------------------------

export class SessionStore {
  private sessions = new Map<string, SessionMetrics>();
  private sweepInterval: ReturnType<typeof setInterval> | null = null;

  constructor(
    private ttlMs: number = 30 * 60 * 1000,
    private maxSessions: number = 100,
  ) {
    this.sweepInterval = setInterval(() => this.sweep(), 60_000);
  }

  getOrCreate(sessionId: string): SessionMetrics {
    let session = this.sessions.get(sessionId);
    if (session) {
      session.lastActivityAt = Date.now();
      return session;
    }

    // Enforce max sessions — reject if full
    if (this.sessions.size >= this.maxSessions) {
      // Evict the oldest session to make room
      this.evictOldest();
    }

    const now = Date.now();
    session = {
      toolCallTimestamps: [],
      distinctTools: new Set(),
      totalTokens: 0,
      pendingOobCount: 0,
      blocked: false,
      createdAt: now,
      lastActivityAt: now,
    };
    this.sessions.set(sessionId, session);
    return session;
  }

  get(sessionId: string): SessionMetrics | undefined {
    return this.sessions.get(sessionId);
  }

  kill(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }

  list(): Array<{ id: string; metrics: SessionMetrics }> {
    return Array.from(this.sessions.entries()).map(([id, metrics]) => ({
      id,
      metrics,
    }));
  }

  get size(): number {
    return this.sessions.size;
  }

  destroy(): void {
    if (this.sweepInterval) {
      clearInterval(this.sweepInterval);
      this.sweepInterval = null;
    }
    this.sessions.clear();
  }

  // -- Internal ---------------------------------------------------------------

  /** Remove sessions that have exceeded their TTL. */
  sweep(): number {
    const now = Date.now();
    let removed = 0;
    for (const [id, session] of this.sessions) {
      if (now - session.lastActivityAt > this.ttlMs) {
        this.sessions.delete(id);
        removed++;
      }
    }
    return removed;
  }

  private evictOldest(): void {
    let oldestId: string | null = null;
    let oldestTime = Infinity;
    for (const [id, session] of this.sessions) {
      if (session.lastActivityAt < oldestTime) {
        oldestTime = session.lastActivityAt;
        oldestId = id;
      }
    }
    if (oldestId) {
      this.sessions.delete(oldestId);
    }
  }
}
