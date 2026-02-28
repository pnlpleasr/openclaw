// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type SecurityEvent = {
  eventType: string;
  sessionId?: string;
  matchedRule?: string;
  requestContext?: Record<string, unknown>;
  timestamp?: number;
};

// ---------------------------------------------------------------------------
// AuditLog
// ---------------------------------------------------------------------------

/**
 * Fixed-capacity ring buffer of security events.
 * When full, the oldest event is evicted to make room.
 */
export class AuditLog {
  private events: SecurityEvent[] = [];

  constructor(private maxSize: number = 1000) {}

  add(event: Omit<SecurityEvent, "timestamp">): void {
    this.events.push({ ...event, timestamp: Date.now() });
    if (this.events.length > this.maxSize) this.events.shift();
  }

  recent(n: number = 50): SecurityEvent[] {
    const count = Math.max(1, Math.min(n, this.maxSize));
    return this.events.slice(-count);
  }

  get size(): number {
    return this.events.length;
  }

  clear(): void {
    this.events = [];
  }
}
