import { describe, test, expect } from "vitest";
import { ToolBuffer, type ToolBufferAction } from "./tool-buffer.js";
import type { SSEEvent } from "./sse-parser.js";

// ---------------------------------------------------------------------------
// Helpers — factory functions for realistic SSE events
// ---------------------------------------------------------------------------

function makeSSE(eventType: string, payload: Record<string, unknown>): SSEEvent {
  const data = JSON.stringify(payload);
  return {
    event: eventType,
    data,
    raw: `event: ${eventType}\ndata: ${data}\n\n`,
  };
}

/** `content_block_start` for a tool_use block. */
function toolBlockStart(
  index: number,
  id: string,
  name: string,
): SSEEvent {
  return makeSSE("content_block_start", {
    type: "content_block_start",
    index,
    content_block: { type: "tool_use", id, name },
  });
}

/** `content_block_start` for a plain text block. */
function textBlockStart(index: number): SSEEvent {
  return makeSSE("content_block_start", {
    type: "content_block_start",
    index,
    content_block: { type: "text", text: "" },
  });
}

/** `content_block_delta` carrying a JSON fragment for a tool_use block. */
function toolJsonDelta(index: number, partialJson: string): SSEEvent {
  return makeSSE("content_block_delta", {
    type: "content_block_delta",
    index,
    delta: { type: "input_json_delta", partial_json: partialJson },
  });
}

/** `content_block_delta` carrying text. */
function textDelta(index: number, text: string): SSEEvent {
  return makeSSE("content_block_delta", {
    type: "content_block_delta",
    index,
    delta: { type: "text_delta", text },
  });
}

/** `content_block_stop` */
function blockStop(index: number): SSEEvent {
  return makeSSE("content_block_stop", {
    type: "content_block_stop",
    index,
  });
}

/** `message_start` event */
function messageStart(): SSEEvent {
  return makeSSE("message_start", {
    type: "message_start",
    message: { id: "msg_01", role: "assistant" },
  });
}

/** `message_stop` event */
function messageStop(): SSEEvent {
  return makeSSE("message_stop", { type: "message_stop" });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("ToolBuffer", () => {
  test("text content_block_start returns 'forward'", () => {
    const buf = new ToolBuffer();
    const action = buf.onEvent(textBlockStart(0));
    expect(action.type).toBe("forward");
  });

  test("tool_use content_block_start returns 'buffer'", () => {
    const buf = new ToolBuffer();
    const action = buf.onEvent(toolBlockStart(0, "call_1", "read_file"));
    expect(action.type).toBe("buffer");
  });

  test("content_block_delta for active tool block returns 'buffer'", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(0, "call_1", "read_file"));
    const action = buf.onEvent(toolJsonDelta(0, '{"path":'));
    expect(action.type).toBe("buffer");
  });

  test("content_block_stop for active tool block returns 'complete'", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(0, "call_1", "read_file"));
    buf.onEvent(toolJsonDelta(0, '{"path":"/tmp"}'));
    const action = buf.onEvent(blockStop(0));
    expect(action.type).toBe("complete");
  });

  test("assembled tool call has correct id, name, and parsed arguments", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(1, "call_42", "write_file"));
    buf.onEvent(toolJsonDelta(1, '{"path":"/tmp/a"'));
    buf.onEvent(toolJsonDelta(1, ',"content":"hello"}'));
    const action = buf.onEvent(blockStop(1));

    expect(action.type).toBe("complete");
    if (action.type !== "complete") throw new Error("unreachable");

    expect(action.toolCall.id).toBe("call_42");
    expect(action.toolCall.name).toBe("write_file");
    expect(action.toolCall.arguments).toEqual({
      path: "/tmp/a",
      content: "hello",
    });
  });

  test("complete action carries all buffered events in order", () => {
    const buf = new ToolBuffer();
    const start = toolBlockStart(0, "call_1", "read_file");
    const delta1 = toolJsonDelta(0, '{"pa');
    const delta2 = toolJsonDelta(0, 'th":"/x"}');
    const stop = blockStop(0);

    buf.onEvent(start);
    buf.onEvent(delta1);
    buf.onEvent(delta2);
    const action = buf.onEvent(stop);

    expect(action.type).toBe("complete");
    if (action.type !== "complete") throw new Error("unreachable");

    expect(action.bufferedEvents).toHaveLength(4);
    expect(action.bufferedEvents[0]).toBe(start);
    expect(action.bufferedEvents[1]).toBe(delta1);
    expect(action.bufferedEvents[2]).toBe(delta2);
    expect(action.bufferedEvents[3]).toBe(stop);
  });

  test("rawEvents on the tool call matches bufferedEvents", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(0, "call_1", "echo"));
    buf.onEvent(toolJsonDelta(0, "{}"));
    const action = buf.onEvent(blockStop(0));

    if (action.type !== "complete") throw new Error("unreachable");
    expect(action.toolCall.rawEvents).toEqual(action.bufferedEvents);
  });

  test("multiple tool calls tracked independently by index", () => {
    const buf = new ToolBuffer();

    // Start two tool blocks at different indices.
    buf.onEvent(toolBlockStart(1, "call_A", "tool_a"));
    buf.onEvent(toolBlockStart(2, "call_B", "tool_b"));

    // Interleaved deltas.
    buf.onEvent(toolJsonDelta(1, '{"x":1}'));
    buf.onEvent(toolJsonDelta(2, '{"y":2}'));

    // Complete block 2 first.
    const actionB = buf.onEvent(blockStop(2));
    expect(actionB.type).toBe("complete");
    if (actionB.type !== "complete") throw new Error("unreachable");
    expect(actionB.toolCall.name).toBe("tool_b");
    expect(actionB.toolCall.arguments).toEqual({ y: 2 });

    // Block 1 is still buffering.
    expect(buf.isBuffering).toBe(true);

    // Complete block 1.
    const actionA = buf.onEvent(blockStop(1));
    expect(actionA.type).toBe("complete");
    if (actionA.type !== "complete") throw new Error("unreachable");
    expect(actionA.toolCall.name).toBe("tool_a");
    expect(actionA.toolCall.arguments).toEqual({ x: 1 });

    expect(buf.isBuffering).toBe(false);
  });

  test("malformed JSON in deltas results in empty arguments", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(0, "call_1", "borked"));
    buf.onEvent(toolJsonDelta(0, '{not valid json'));
    const action = buf.onEvent(blockStop(0));

    if (action.type !== "complete") throw new Error("unreachable");
    expect(action.toolCall.arguments).toEqual({});
  });

  test("tool block with no deltas (empty JSON) produces empty arguments", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(0, "call_1", "noop"));
    const action = buf.onEvent(blockStop(0));

    if (action.type !== "complete") throw new Error("unreachable");
    // Empty jsonChunks → join("") → "" → JSON.parse("{}") → {}
    expect(action.toolCall.arguments).toEqual({});
  });

  test("non-JSON event data returns 'forward'", () => {
    const buf = new ToolBuffer();
    const event: SSEEvent = {
      event: "done",
      data: "[DONE]",
      raw: "data: [DONE]\n\n",
    };
    expect(buf.onEvent(event).type).toBe("forward");
  });

  test("message_start event returns 'forward'", () => {
    const buf = new ToolBuffer();
    expect(buf.onEvent(messageStart()).type).toBe("forward");
  });

  test("message_stop event returns 'forward'", () => {
    const buf = new ToolBuffer();
    expect(buf.onEvent(messageStop()).type).toBe("forward");
  });

  test("text delta for an index that is NOT being buffered returns 'forward'", () => {
    const buf = new ToolBuffer();
    // No tool block started at index 0.
    expect(buf.onEvent(textDelta(0, "Hello")).type).toBe("forward");
  });

  test("content_block_stop for an index that is NOT buffered returns 'forward'", () => {
    const buf = new ToolBuffer();
    expect(buf.onEvent(blockStop(5)).type).toBe("forward");
  });

  test("isBuffering reflects active state", () => {
    const buf = new ToolBuffer();
    expect(buf.isBuffering).toBe(false);

    buf.onEvent(toolBlockStart(0, "call_1", "read_file"));
    expect(buf.isBuffering).toBe(true);

    buf.onEvent(toolJsonDelta(0, "{}"));
    expect(buf.isBuffering).toBe(true);

    buf.onEvent(blockStop(0));
    expect(buf.isBuffering).toBe(false);
  });

  test("reset() clears all buffered state", () => {
    const buf = new ToolBuffer();
    buf.onEvent(toolBlockStart(0, "call_1", "a"));
    buf.onEvent(toolBlockStart(1, "call_2", "b"));
    expect(buf.isBuffering).toBe(true);

    buf.reset();
    expect(buf.isBuffering).toBe(false);

    // After reset, stop events for old blocks should forward (not tracked).
    expect(buf.onEvent(blockStop(0)).type).toBe("forward");
    expect(buf.onEvent(blockStop(1)).type).toBe("forward");
  });

  test("text-only stream: every event is forwarded", () => {
    const buf = new ToolBuffer();
    const events = [
      messageStart(),
      textBlockStart(0),
      textDelta(0, "Hello "),
      textDelta(0, "world"),
      blockStop(0),
      messageStop(),
    ];
    const actions = events.map((e) => buf.onEvent(e));
    expect(actions.every((a) => a.type === "forward")).toBe(true);
  });

  test("mixed text and tool blocks: text forwards, tool buffers", () => {
    const buf = new ToolBuffer();

    // Text block (index 0)
    expect(buf.onEvent(textBlockStart(0)).type).toBe("forward");
    expect(buf.onEvent(textDelta(0, "Hi")).type).toBe("forward");
    expect(buf.onEvent(blockStop(0)).type).toBe("forward");

    // Tool block (index 1)
    expect(buf.onEvent(toolBlockStart(1, "c1", "tool")).type).toBe("buffer");
    expect(buf.onEvent(toolJsonDelta(1, "{}")).type).toBe("buffer");
    const complete = buf.onEvent(blockStop(1));
    expect(complete.type).toBe("complete");
  });
});
