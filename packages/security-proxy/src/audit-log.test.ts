import { describe, it, expect, beforeEach } from "vitest";
import { AuditLog } from "./audit-log.js";

describe("AuditLog", () => {
  let log: AuditLog;

  beforeEach(() => {
    log = new AuditLog(5);
  });

  it("starts empty", () => {
    expect(log.size).toBe(0);
    expect(log.recent()).toEqual([]);
  });

  it("adds events with auto-generated timestamp", () => {
    log.add({ eventType: "test_event" });
    const events = log.recent();
    expect(events).toHaveLength(1);
    expect(events[0].eventType).toBe("test_event");
    expect(events[0].timestamp).toBeTypeOf("number");
  });

  it("preserves all event fields", () => {
    log.add({
      eventType: "injection_blocked",
      sessionId: "sess-1",
      matchedRule: "rule_42",
      requestContext: { score: 0.85 },
    });
    const event = log.recent(1)[0];
    expect(event.eventType).toBe("injection_blocked");
    expect(event.sessionId).toBe("sess-1");
    expect(event.matchedRule).toBe("rule_42");
    expect(event.requestContext).toEqual({ score: 0.85 });
  });

  it("returns the most recent N events", () => {
    log.add({ eventType: "a" });
    log.add({ eventType: "b" });
    log.add({ eventType: "c" });
    const recent = log.recent(2);
    expect(recent).toHaveLength(2);
    expect(recent[0].eventType).toBe("b");
    expect(recent[1].eventType).toBe("c");
  });

  it("evicts oldest when over capacity", () => {
    for (let i = 0; i < 7; i++) {
      log.add({ eventType: `event-${i}` });
    }
    expect(log.size).toBe(5);
    const all = log.recent(10);
    expect(all[0].eventType).toBe("event-2");
    expect(all[4].eventType).toBe("event-6");
  });

  it("clear() empties the log", () => {
    log.add({ eventType: "x" });
    log.add({ eventType: "y" });
    log.clear();
    expect(log.size).toBe(0);
    expect(log.recent()).toEqual([]);
  });

  it("defaults to returning last 50 events", () => {
    const bigLog = new AuditLog(100);
    for (let i = 0; i < 80; i++) {
      bigLog.add({ eventType: `e-${i}` });
    }
    expect(bigLog.recent()).toHaveLength(50);
  });
});
