import { describe, test, expect } from "vitest";
import { createSSEParser, serializeSSEEvent, type SSEEvent } from "./sse-parser.js";

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

/**
 * Run an array of string chunks through the SSE parser and collect all
 * emitted events.
 */
async function parseChunks(chunks: string[]): Promise<SSEEvent[]> {
  const parser = createSSEParser();
  const writer = parser.writable.getWriter();
  const reader = parser.readable.getReader();
  const events: SSEEvent[] = [];

  const readPromise = (async () => {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      events.push(value);
    }
  })();

  for (const chunk of chunks) {
    await writer.write(chunk);
  }
  await writer.close();
  await readPromise;
  return events;
}

// ---------------------------------------------------------------------------
// createSSEParser
// ---------------------------------------------------------------------------

describe("createSSEParser", () => {
  test("parses a single complete event", async () => {
    const events = await parseChunks([
      'event: message_start\ndata: {"type":"message_start"}\n\n',
    ]);
    expect(events).toHaveLength(1);
    expect(events[0].event).toBe("message_start");
    expect(events[0].data).toBe('{"type":"message_start"}');
  });

  test("parses multiple events in one chunk", async () => {
    const events = await parseChunks([
      'event: message_start\ndata: {"type":"message_start"}\n\n' +
        'event: content_block_start\ndata: {"type":"content_block_start"}\n\n',
    ]);
    expect(events).toHaveLength(2);
    expect(events[0].event).toBe("message_start");
    expect(events[0].data).toBe('{"type":"message_start"}');
    expect(events[1].event).toBe("content_block_start");
    expect(events[1].data).toBe('{"type":"content_block_start"}');
  });

  test("handles events split across chunks", async () => {
    const events = await parseChunks([
      "event: message_st",
      "art\ndata: {\"type\":",
      '"message_start"}\n\n',
    ]);
    expect(events).toHaveLength(1);
    expect(events[0].event).toBe("message_start");
    expect(events[0].data).toBe('{"type":"message_start"}');
  });

  test("handles multi-line data fields", async () => {
    const events = await parseChunks([
      "data: line one\ndata: line two\ndata: line three\n\n",
    ]);
    expect(events).toHaveLength(1);
    expect(events[0].data).toBe("line one\nline two\nline three");
    expect(events[0].event).toBeUndefined();
  });

  test("handles [DONE] sentinel", async () => {
    const events = await parseChunks(["data: [DONE]\n\n"]);
    expect(events).toHaveLength(1);
    expect(events[0].event).toBe("done");
    expect(events[0].data).toBe("[DONE]");
    expect(events[0].raw).toBe("data: [DONE]\n\n");
  });

  test("ignores comment lines but includes in raw", async () => {
    const raw = ": keepalive\ndata: hello\n\n";
    const events = await parseChunks([raw]);
    expect(events).toHaveLength(1);
    expect(events[0].data).toBe("hello");
    expect(events[0].raw).toContain(": keepalive");
  });

  test("handles empty data fields", async () => {
    const events = await parseChunks(["data: \n\n"]);
    expect(events).toHaveLength(1);
    expect(events[0].data).toBe("");
  });

  test("handles data field with no space after colon", async () => {
    const events = await parseChunks(["data:noSpace\n\n"]);
    expect(events).toHaveLength(1);
    expect(events[0].data).toBe("noSpace");
  });

  test("handles event with id field", async () => {
    const events = await parseChunks([
      "id: msg_123\nevent: delta\ndata: hello\n\n",
    ]);
    expect(events).toHaveLength(1);
    expect(events[0].id).toBe("msg_123");
    expect(events[0].event).toBe("delta");
    expect(events[0].data).toBe("hello");
  });

  test("skips comment-only blocks", async () => {
    const events = await parseChunks([
      ": this is just a comment\n\n" +
        'event: real\ndata: {"ok":true}\n\n',
    ]);
    // Comment-only block has no data field, so it should not emit an event
    expect(events).toHaveLength(1);
    expect(events[0].event).toBe("real");
  });

  test("handles a realistic Anthropic stream", async () => {
    const stream =
      'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_01"}}\n\n' +
      'event: content_block_start\ndata: {"type":"content_block_start","index":0}\n\n' +
      'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"text":"Hi"}}\n\n' +
      'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n' +
      'event: message_stop\ndata: {"type":"message_stop"}\n\n';

    const events = await parseChunks([stream]);
    expect(events).toHaveLength(5);
    expect(events[0].event).toBe("message_start");
    expect(events[4].event).toBe("message_stop");
  });

  test("handles a realistic Anthropic stream split into many small chunks", async () => {
    const fullStream =
      'event: message_start\ndata: {"type":"message_start"}\n\n' +
      'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"text":"Hello"}}\n\n';

    // Split into 3-character chunks to stress-test boundary handling
    const chunks: string[] = [];
    for (let i = 0; i < fullStream.length; i += 3) {
      chunks.push(fullStream.slice(i, i + 3));
    }

    const events = await parseChunks(chunks);
    expect(events).toHaveLength(2);
    expect(events[0].event).toBe("message_start");
    expect(events[1].event).toBe("content_block_delta");
    expect(JSON.parse(events[1].data)).toEqual({
      type: "content_block_delta",
      delta: { text: "Hello" },
    });
  });

  test("handles OpenAI-style stream with data-only events", async () => {
    const stream =
      'data: {"id":"chatcmpl-1","choices":[{"delta":{"content":"Hello"}}]}\n\n' +
      'data: {"id":"chatcmpl-1","choices":[{"delta":{"content":" world"}}]}\n\n' +
      "data: [DONE]\n\n";

    const events = await parseChunks([stream]);
    expect(events).toHaveLength(3);
    expect(events[0].event).toBeUndefined();
    expect(events[0].data).toContain("chatcmpl-1");
    expect(events[2].event).toBe("done");
    expect(events[2].data).toBe("[DONE]");
  });

  test("preserves raw text for each event", async () => {
    const rawEvent = 'event: delta\ndata: {"text":"hi"}\n\n';
    const events = await parseChunks([rawEvent]);
    expect(events).toHaveLength(1);
    expect(events[0].raw).toBe(rawEvent);
  });

  test("handles flush for incomplete final event", async () => {
    // Some streams may not end with a trailing \n\n
    const events = await parseChunks(["data: final"]);
    expect(events).toHaveLength(1);
    expect(events[0].data).toBe("final");
  });

  test("handles mixed events and comments", async () => {
    const stream =
      ": keep-alive\n" +
      'event: start\ndata: {"type":"start"}\n\n' +
      ": another keep-alive\n\n" +
      'event: stop\ndata: {"type":"stop"}\n\n';

    const events = await parseChunks([stream]);
    // The first comment attaches to the "start" event block.
    // The standalone comment block has no data, so it's skipped.
    expect(events).toHaveLength(2);
    expect(events[0].event).toBe("start");
    expect(events[1].event).toBe("stop");
  });
});

// ---------------------------------------------------------------------------
// serializeSSEEvent
// ---------------------------------------------------------------------------

describe("serializeSSEEvent", () => {
  test("uses raw field if available", () => {
    const event: SSEEvent = {
      event: "delta",
      data: '{"text":"hi"}',
      raw: 'event: delta\ndata: {"text":"hi"}\n\n',
    };
    expect(serializeSSEEvent(event)).toBe('event: delta\ndata: {"text":"hi"}\n\n');
  });

  test("builds from fields if raw is empty", () => {
    const event: SSEEvent = {
      event: "message",
      data: '{"type":"message"}',
      raw: "",
    };
    const serialized = serializeSSEEvent(event);
    expect(serialized).toBe('event: message\ndata: {"type":"message"}\n\n');
  });

  test("builds from fields with id", () => {
    const event: SSEEvent = {
      event: "delta",
      data: "hello",
      id: "123",
      raw: "",
    };
    const serialized = serializeSSEEvent(event);
    expect(serialized).toContain("event: delta\n");
    expect(serialized).toContain("id: 123\n");
    expect(serialized).toContain("data: hello\n");
    expect(serialized).toEndWith("\n\n");
  });

  test("handles multi-line data in serialization", () => {
    const event: SSEEvent = {
      data: "line one\nline two",
      raw: "",
    };
    const serialized = serializeSSEEvent(event);
    expect(serialized).toBe("data: line one\ndata: line two\n\n");
  });

  test("handles data-only event without event type", () => {
    const event: SSEEvent = {
      data: '{"ok":true}',
      raw: "",
    };
    const serialized = serializeSSEEvent(event);
    expect(serialized).toBe('data: {"ok":true}\n\n');
  });

  test("round-trips through parse and serialize", async () => {
    const original = 'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"text":"Hi"}}\n\n';
    const events = await parseChunks([original]);
    expect(events).toHaveLength(1);
    const serialized = serializeSSEEvent(events[0]);
    expect(serialized).toBe(original);
  });
});
