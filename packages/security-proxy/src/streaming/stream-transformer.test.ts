import { describe, test, expect, vi } from "vitest";
import {
  createStreamTransformer,
  type ToolCallValidator,
  type ValidatorResult,
} from "./stream-transformer.js";
import type { SSEEvent } from "./sse-parser.js";
import type { NormalizedToolCall } from "../providers/types.js";

// ---------------------------------------------------------------------------
// Helpers — run events through the transformer and collect output
// ---------------------------------------------------------------------------

async function transformEvents(
  events: SSEEvent[],
  validator: ToolCallValidator,
  canaryScanner?: (text: string) => { detected: boolean; token?: string },
): Promise<SSEEvent[]> {
  const transformer = createStreamTransformer({ validator, canaryScanner });
  const writer = transformer.writable.getWriter();
  const reader = transformer.readable.getReader();
  const output: SSEEvent[] = [];

  const readPromise = (async () => {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      output.push(value);
    }
  })();

  for (const event of events) {
    await writer.write(event);
  }
  await writer.close();
  await readPromise;
  return output;
}

// ---------------------------------------------------------------------------
// SSE event factories (same as tool-buffer.test.ts)
// ---------------------------------------------------------------------------

function makeSSE(eventType: string, payload: Record<string, unknown>): SSEEvent {
  const data = JSON.stringify(payload);
  return {
    event: eventType,
    data,
    raw: `event: ${eventType}\ndata: ${data}\n\n`,
  };
}

function toolBlockStart(index: number, id: string, name: string): SSEEvent {
  return makeSSE("content_block_start", {
    type: "content_block_start",
    index,
    content_block: { type: "tool_use", id, name },
  });
}

function textBlockStart(index: number): SSEEvent {
  return makeSSE("content_block_start", {
    type: "content_block_start",
    index,
    content_block: { type: "text", text: "" },
  });
}

function toolJsonDelta(index: number, partialJson: string): SSEEvent {
  return makeSSE("content_block_delta", {
    type: "content_block_delta",
    index,
    delta: { type: "input_json_delta", partial_json: partialJson },
  });
}

function textDelta(index: number, text: string): SSEEvent {
  return makeSSE("content_block_delta", {
    type: "content_block_delta",
    index,
    delta: { type: "text_delta", text },
  });
}

function blockStop(index: number): SSEEvent {
  return makeSSE("content_block_stop", {
    type: "content_block_stop",
    index,
  });
}

function messageStart(): SSEEvent {
  return makeSSE("message_start", {
    type: "message_start",
    message: { id: "msg_01", role: "assistant" },
  });
}

function messageStop(): SSEEvent {
  return makeSSE("message_stop", { type: "message_stop" });
}

// ---------------------------------------------------------------------------
// Common validators
// ---------------------------------------------------------------------------

const alwaysApprove: ToolCallValidator = async () => ({ action: "approve" });
const alwaysBlock: ToolCallValidator = async () => ({
  action: "block",
  reason: "denied by policy",
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("createStreamTransformer", () => {
  // ---- Text-only streams ----

  test("text-only stream: all events forwarded (output length = input length)", async () => {
    const events = [
      messageStart(),
      textBlockStart(0),
      textDelta(0, "Hello "),
      textDelta(0, "world"),
      blockStop(0),
      messageStop(),
    ];

    const output = await transformEvents(events, alwaysApprove);
    expect(output).toHaveLength(events.length);
    // Every event should be the same reference (forwarded, not copied).
    for (let i = 0; i < events.length; i++) {
      expect(output[i]).toBe(events[i]);
    }
  });

  // ---- Approved tool call ----

  test("stream with approved tool call: tool call events forwarded after validation", async () => {
    const events = [
      messageStart(),
      toolBlockStart(0, "call_1", "read_file"),
      toolJsonDelta(0, '{"path":"/tmp/a"}'),
      blockStop(0),
      messageStop(),
    ];

    const output = await transformEvents(events, alwaysApprove);

    // message_start (forwarded) + 3 tool events (flushed after approve) + message_stop (forwarded)
    expect(output).toHaveLength(5);
    expect(output[0]).toBe(events[0]); // message_start
    expect(output[1]).toBe(events[1]); // tool block start
    expect(output[2]).toBe(events[2]); // tool json delta
    expect(output[3]).toBe(events[3]); // block stop
    expect(output[4]).toBe(events[4]); // message_stop
  });

  // ---- Blocked tool call ----

  test("stream with blocked tool call: events replaced with synthetic text block", async () => {
    const events = [
      messageStart(),
      toolBlockStart(0, "call_1", "delete_file"),
      toolJsonDelta(0, '{"path":"/etc/passwd"}'),
      blockStop(0),
      messageStop(),
    ];

    const output = await transformEvents(events, alwaysBlock);

    // message_start + synthetic text + message_stop = 3
    expect(output).toHaveLength(3);
    expect(output[0]).toBe(events[0]); // message_start forwarded

    // Synthetic block message.
    const syntheticData = JSON.parse(output[1].data);
    expect(syntheticData.delta.type).toBe("text_delta");
    expect(syntheticData.delta.text).toContain("delete_file");
    expect(syntheticData.delta.text).toContain("denied by policy");

    expect(output[2]).toBe(events[4]); // message_stop forwarded
  });

  // ---- Mixed text + tool call ----

  test("mixed text + tool call: text forwarded immediately, tool call validated", async () => {
    const events = [
      messageStart(),
      // Text block at index 0
      textBlockStart(0),
      textDelta(0, "Let me run that"),
      blockStop(0),
      // Tool block at index 1
      toolBlockStart(1, "call_1", "execute"),
      toolJsonDelta(1, '{"cmd":"ls"}'),
      blockStop(1),
      messageStop(),
    ];

    const output = await transformEvents(events, alwaysApprove);

    // All events forwarded (text immediately, tool after approve).
    expect(output).toHaveLength(events.length);
  });

  test("mixed text + blocked tool: text forwarded, tool replaced", async () => {
    const events = [
      messageStart(),
      textBlockStart(0),
      textDelta(0, "I will try"),
      blockStop(0),
      toolBlockStart(1, "call_1", "evil_tool"),
      toolJsonDelta(1, "{}"),
      blockStop(1),
      messageStop(),
    ];

    const output = await transformEvents(events, alwaysBlock);

    // 4 text events forwarded + 1 synthetic block text + 1 message_stop = 6
    // message_start, textBlockStart, textDelta, blockStop(0), synthetic, messageStop
    expect(output).toHaveLength(6);

    // First 4 are the text events (forwarded directly).
    expect(output[0]).toBe(events[0]);
    expect(output[1]).toBe(events[1]);
    expect(output[2]).toBe(events[2]);
    expect(output[3]).toBe(events[3]);

    // 5th is synthetic.
    const synthData = JSON.parse(output[4].data);
    expect(synthData.delta.text).toContain("evil_tool");
    expect(synthData.delta.text).toContain("blocked");

    // 6th is message_stop.
    expect(output[5]).toBe(events[7]);
  });

  // ---- Canary in text delta ----

  test("canary in text delta: stream terminated with error event", async () => {
    const events = [
      messageStart(),
      textBlockStart(0),
      textDelta(0, "Normal text"),
      textDelta(0, "CANARY_abc123_TOKEN"),
      textDelta(0, "This should not appear"),
      blockStop(0),
      messageStop(),
    ];

    const scanner = (text: string) => {
      if (text.includes("CANARY_abc123_TOKEN")) {
        return { detected: true, token: "CANARY_abc123_TOKEN" };
      }
      return { detected: false };
    };

    const output = await transformEvents(events, alwaysApprove, scanner);

    // message_start, textBlockStart, first textDelta forwarded, then error event
    // The canary delta triggers termination, so subsequent events are not processed.
    expect(output.length).toBeGreaterThanOrEqual(3);

    // The last event should be the synthetic error.
    const lastEvent = output[output.length - 1];
    const lastData = JSON.parse(lastEvent.data);
    expect(lastData.type).toBe("error");
    expect(lastData.error.type).toBe("security_block");
    expect(lastData.error.message).toContain("canary token detected");

    // Events after the canary should NOT appear.
    const allTexts = output
      .map((e) => {
        try {
          return JSON.parse(e.data);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
    const hasPostCanary = allTexts.some(
      (d) => d?.delta?.text === "This should not appear",
    );
    expect(hasPostCanary).toBe(false);
  });

  test("canary scanner not triggered for non-matching text", async () => {
    const events = [
      messageStart(),
      textBlockStart(0),
      textDelta(0, "Perfectly safe text"),
      blockStop(0),
      messageStop(),
    ];

    const scanner = (text: string) => {
      if (text.includes("CANARY")) {
        return { detected: true, token: "CANARY" };
      }
      return { detected: false };
    };

    const output = await transformEvents(events, alwaysApprove, scanner);
    expect(output).toHaveLength(events.length);
  });

  // ---- Multiple tool calls ----

  test("multiple tool calls: each validated independently", async () => {
    const validatedCalls: NormalizedToolCall[] = [];
    const validator: ToolCallValidator = async (tc) => {
      validatedCalls.push(tc);
      // Approve "safe_tool", block "dangerous_tool".
      if (tc.name === "dangerous_tool") {
        return { action: "block", reason: "dangerous" };
      }
      return { action: "approve" };
    };

    const events = [
      messageStart(),
      toolBlockStart(0, "call_1", "safe_tool"),
      toolJsonDelta(0, '{"a":1}'),
      blockStop(0),
      toolBlockStart(1, "call_2", "dangerous_tool"),
      toolJsonDelta(1, '{"b":2}'),
      blockStop(1),
      messageStop(),
    ];

    const output = await transformEvents(events, validator);

    // Validator should have been called twice.
    expect(validatedCalls).toHaveLength(2);
    expect(validatedCalls[0].name).toBe("safe_tool");
    expect(validatedCalls[1].name).toBe("dangerous_tool");

    // Output: message_start + 3 safe_tool events + 1 synthetic block + message_stop = 6
    expect(output).toHaveLength(6);

    // safe_tool events flushed.
    expect(output[1]).toBe(events[1]);
    expect(output[2]).toBe(events[2]);
    expect(output[3]).toBe(events[3]);

    // dangerous_tool replaced with synthetic text.
    const synthData = JSON.parse(output[4].data);
    expect(synthData.delta.text).toContain("dangerous_tool");
    expect(synthData.delta.text).toContain("dangerous");
  });

  // ---- Validator receives correct data ----

  test("validator called with correct NormalizedToolCall data", async () => {
    let captured: NormalizedToolCall | null = null;
    const validator: ToolCallValidator = async (tc) => {
      captured = tc;
      return { action: "approve" };
    };

    const events = [
      toolBlockStart(3, "call_xyz", "my_tool"),
      toolJsonDelta(3, '{"key":"value"'),
      toolJsonDelta(3, ',"num":42}'),
      blockStop(3),
    ];

    await transformEvents(events, validator);

    expect(captured).not.toBeNull();
    expect(captured!.id).toBe("call_xyz");
    expect(captured!.name).toBe("my_tool");
    expect(captured!.arguments).toEqual({ key: "value", num: 42 });
    expect(captured!.rawEvents).toHaveLength(4);
  });

  // ---- OOB-pending ----

  test("oob-pending result produces pending message", async () => {
    const validator: ToolCallValidator = async () => ({
      action: "oob-pending",
      requestId: "req_abc123",
    });

    const events = [
      toolBlockStart(0, "call_1", "deploy"),
      toolJsonDelta(0, "{}"),
      blockStop(0),
    ];

    const output = await transformEvents(events, validator);

    expect(output).toHaveLength(1);
    const data = JSON.parse(output[0].data);
    expect(data.delta.type).toBe("text_delta");
    expect(data.delta.text).toContain("deploy");
    expect(data.delta.text).toContain("pending approval");
    expect(data.delta.text).toContain("req_abc123");
  });

  // ---- Edge cases ----

  test("empty stream produces no output", async () => {
    const output = await transformEvents([], alwaysApprove);
    expect(output).toHaveLength(0);
  });

  test("[DONE] sentinel event is forwarded", async () => {
    const done: SSEEvent = {
      event: "done",
      data: "[DONE]",
      raw: "data: [DONE]\n\n",
    };
    const output = await transformEvents([done], alwaysApprove);
    expect(output).toHaveLength(1);
    expect(output[0]).toBe(done);
  });

  test("async validator is awaited before flushing", async () => {
    const order: string[] = [];

    const slowValidator: ToolCallValidator = async () => {
      order.push("validator-start");
      await new Promise((r) => setTimeout(r, 50));
      order.push("validator-end");
      return { action: "approve" };
    };

    const events = [
      toolBlockStart(0, "call_1", "slow_tool"),
      toolJsonDelta(0, "{}"),
      blockStop(0),
    ];

    const output = await transformEvents(events, slowValidator);

    // Validator completed before we got the output.
    expect(order).toEqual(["validator-start", "validator-end"]);
    // All tool events flushed.
    expect(output).toHaveLength(3);
  });

  test("canary scanner does not interfere with tool_use input_json_delta", async () => {
    // The canary scanner should only check text_delta, not input_json_delta.
    const scanner = vi.fn((_text: string) => ({ detected: false }));

    const events = [
      toolBlockStart(0, "call_1", "tool"),
      toolJsonDelta(0, '{"canary":"CANARY_TOKEN"}'),
      blockStop(0),
    ];

    const output = await transformEvents(events, alwaysApprove, scanner);

    // Tool events are buffered by the ToolBuffer (not forwarded to canary
    // scanner at the text_delta check). The scanner should NOT be called for
    // input_json_delta events since they don't have delta.type === "text_delta".
    // Even if the scanner were invoked on non-text-delta data, it returns
    // { detected: false } so the stream should proceed normally.
    expect(output).toHaveLength(3);
  });

  test("synthetic text event has correct SSE structure", async () => {
    const events = [
      toolBlockStart(0, "call_1", "forbidden"),
      toolJsonDelta(0, "{}"),
      blockStop(0),
    ];

    const output = await transformEvents(events, alwaysBlock);

    expect(output).toHaveLength(1);
    const synthetic = output[0];

    // Should have proper SSE event type.
    expect(synthetic.event).toBe("content_block_delta");

    // Raw should be a valid SSE frame.
    expect(synthetic.raw).toContain("event: content_block_delta");
    expect(synthetic.raw).toContain("data: ");
    expect(synthetic.raw).toEndWith("\n\n");

    // Data should be valid JSON.
    const data = JSON.parse(synthetic.data);
    expect(data.type).toBe("content_block_delta");
    expect(data.index).toBe(999);
    expect(data.delta.type).toBe("text_delta");
  });
});
