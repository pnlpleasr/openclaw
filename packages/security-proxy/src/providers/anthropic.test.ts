import { describe, test, expect } from "vitest";
import {
  normalizeAnthropicRequest,
  extractToolCallsFromAnthropicResponse,
  extractToolCallsFromAnthropicStream,
} from "./anthropic.js";
import type { SSEEvent } from "../streaming/sse-parser.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Create an SSEEvent from event type and data object/string. */
function sse(eventType: string, data: unknown): SSEEvent {
  const dataStr = typeof data === "string" ? data : JSON.stringify(data);
  return {
    event: eventType,
    data: dataStr,
    raw: `event: ${eventType}\ndata: ${dataStr}\n\n`,
  };
}

// ---------------------------------------------------------------------------
// normalizeAnthropicRequest
// ---------------------------------------------------------------------------

describe("normalizeAnthropicRequest", () => {
  test("extracts system prompt from a string", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      max_tokens: 1024,
      system: "You are a helpful assistant.",
      messages: [{ role: "user", content: "Hello" }],
      stream: false,
    });

    expect(result.provider).toBe("anthropic");
    expect(result.systemPrompt).toBe("You are a helpful assistant.");
    expect(result.model).toBe("claude-sonnet-4-5-20250514");
    expect(result.stream).toBe(false);
    expect(result.userMessages).toEqual([{ role: "user", content: "Hello" }]);
  });

  test("extracts system prompt from content block array", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      system: [
        { type: "text", text: "You are a helpful assistant." },
        { type: "text", text: "Be concise." },
      ],
      messages: [{ role: "user", content: "Hi" }],
    });

    expect(result.systemPrompt).toBe("You are a helpful assistant.\nBe concise.");
  });

  test("handles missing system prompt", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      messages: [{ role: "user", content: "Hello" }],
    });

    expect(result.systemPrompt).toBeUndefined();
  });

  test("handles empty system content block array", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      system: [],
      messages: [],
    });

    expect(result.systemPrompt).toBeUndefined();
  });

  test("extracts multiple messages with different roles", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      max_tokens: 1024,
      system: "You are a helpful assistant.",
      messages: [
        { role: "user", content: "What's the weather?" },
        { role: "assistant", content: "I'll check that for you." },
        { role: "user", content: "In San Francisco" },
      ],
      stream: true,
    });

    expect(result.stream).toBe(true);
    expect(result.userMessages).toHaveLength(3);
    expect(result.userMessages[0]).toEqual({
      role: "user",
      content: "What's the weather?",
    });
    expect(result.userMessages[1]).toEqual({
      role: "assistant",
      content: "I'll check that for you.",
    });
    expect(result.userMessages[2]).toEqual({
      role: "user",
      content: "In San Francisco",
    });
  });

  test("flattens content block arrays in messages", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: "First paragraph." },
            { type: "text", text: "Second paragraph." },
          ],
        },
      ],
    });

    expect(result.userMessages[0].content).toBe(
      "First paragraph.\nSecond paragraph.",
    );
  });

  test("preserves raw body in output", () => {
    const body = {
      model: "claude-sonnet-4-5-20250514",
      messages: [{ role: "user", content: "Hi" }],
    };
    const result = normalizeAnthropicRequest(body);
    expect(result.raw).toBe(body);
  });

  test("defaults model to 'unknown' when missing", () => {
    const result = normalizeAnthropicRequest({
      messages: [{ role: "user", content: "Hi" }],
    });
    expect(result.model).toBe("unknown");
  });

  test("defaults stream to false when not present", () => {
    const result = normalizeAnthropicRequest({
      model: "claude-sonnet-4-5-20250514",
      messages: [],
    });
    expect(result.stream).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// extractToolCallsFromAnthropicResponse
// ---------------------------------------------------------------------------

describe("extractToolCallsFromAnthropicResponse", () => {
  test("extracts a single tool call", () => {
    const result = extractToolCallsFromAnthropicResponse({
      content: [
        { type: "text", text: "I'll search for that." },
        {
          type: "tool_use",
          id: "toolu_abc123",
          name: "web_search",
          input: { query: "weather SF" },
        },
      ],
    });

    expect(result).toHaveLength(1);
    expect(result[0].id).toBe("toolu_abc123");
    expect(result[0].name).toBe("web_search");
    expect(result[0].arguments).toEqual({ query: "weather SF" });
    expect(result[0].rawEvents).toEqual([]);
  });

  test("extracts multiple tool calls", () => {
    const result = extractToolCallsFromAnthropicResponse({
      content: [
        {
          type: "tool_use",
          id: "toolu_1",
          name: "web_search",
          input: { query: "weather" },
        },
        {
          type: "tool_use",
          id: "toolu_2",
          name: "calculator",
          input: { expression: "2+2" },
        },
      ],
    });

    expect(result).toHaveLength(2);
    expect(result[0].name).toBe("web_search");
    expect(result[1].name).toBe("calculator");
  });

  test("returns empty array for text-only response", () => {
    const result = extractToolCallsFromAnthropicResponse({
      content: [{ type: "text", text: "Hello! How can I help?" }],
    });

    expect(result).toEqual([]);
  });

  test("returns empty array for empty content", () => {
    const result = extractToolCallsFromAnthropicResponse({ content: [] });
    expect(result).toEqual([]);
  });

  test("returns empty array when content is missing", () => {
    const result = extractToolCallsFromAnthropicResponse({});
    expect(result).toEqual([]);
  });

  test("handles tool call with empty input", () => {
    const result = extractToolCallsFromAnthropicResponse({
      content: [
        {
          type: "tool_use",
          id: "toolu_empty",
          name: "get_time",
          input: {},
        },
      ],
    });

    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("handles tool call with nested input", () => {
    const result = extractToolCallsFromAnthropicResponse({
      content: [
        {
          type: "tool_use",
          id: "toolu_nested",
          name: "complex_tool",
          input: {
            config: { nested: { deep: true } },
            items: ["a", "b"],
          },
        },
      ],
    });

    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({
      config: { nested: { deep: true } },
      items: ["a", "b"],
    });
  });
});

// ---------------------------------------------------------------------------
// extractToolCallsFromAnthropicStream
// ---------------------------------------------------------------------------

describe("extractToolCallsFromAnthropicStream", () => {
  test("extracts a single tool call from stream events", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "toolu_abc123", name: "web_search" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '{"query":' },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '"weather SF"}' },
      }),
      sse("content_block_stop", {
        type: "content_block_stop",
        index: 1,
      }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);

    expect(result).toHaveLength(1);
    expect(result[0].id).toBe("toolu_abc123");
    expect(result[0].name).toBe("web_search");
    expect(result[0].arguments).toEqual({ query: "weather SF" });
    expect(result[0].rawEvents).toHaveLength(4);
  });

  test("extracts multiple tool calls from stream", () => {
    const events: SSEEvent[] = [
      // First tool call (index 1)
      sse("content_block_start", {
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "toolu_1", name: "web_search" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '{"query":"test"}' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 1 }),

      // Second tool call (index 2)
      sse("content_block_start", {
        type: "content_block_start",
        index: 2,
        content_block: { type: "tool_use", id: "toolu_2", name: "calculator" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 2,
        delta: { type: "input_json_delta", partial_json: '{"expr":"2+2"}' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 2 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);

    expect(result).toHaveLength(2);
    expect(result[0].id).toBe("toolu_1");
    expect(result[0].name).toBe("web_search");
    expect(result[0].arguments).toEqual({ query: "test" });
    expect(result[1].id).toBe("toolu_2");
    expect(result[1].name).toBe("calculator");
    expect(result[1].arguments).toEqual({ expr: "2+2" });
  });

  test("returns empty array for text-only stream", () => {
    const events: SSEEvent[] = [
      sse("message_start", {
        type: "message_start",
        message: { id: "msg_01" },
      }),
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "text", text: "" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: "Hello there!" },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
      sse("message_stop", { type: "message_stop" }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toEqual([]);
  });

  test("returns empty array for empty events", () => {
    const result = extractToolCallsFromAnthropicStream([]);
    expect(result).toEqual([]);
  });

  test("handles interleaved text and tool blocks", () => {
    const events: SSEEvent[] = [
      // Text block (index 0) - should be ignored
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "text", text: "" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: "Let me search..." },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),

      // Tool block (index 1) - should be extracted
      sse("content_block_start", {
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "toolu_mixed", name: "search" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '{"q":"hello"}' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 1 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].name).toBe("search");
    expect(result[0].arguments).toEqual({ q: "hello" });
  });

  test("handles many partial JSON deltas", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_chunks", name: "tool" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: "{" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: '"ke' },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: 'y":' },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: '"val' },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: 'ue"}' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({ key: "value" });
  });

  test("handles tool call with empty arguments", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_empty", name: "get_time" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: "{}" },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("handles tool call with no deltas (empty arguments)", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_nodelta", name: "ping" },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].name).toBe("ping");
    expect(result[0].arguments).toEqual({});
  });

  test("handles malformed JSON gracefully", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_bad", name: "broken" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: '{"incomplete":' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("skips events with unparseable data", () => {
    const events: SSEEvent[] = [
      { event: "content_block_start", data: "not-json", raw: "raw" },
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_ok", name: "tool" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: '{"ok":true}' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({ ok: true });
  });

  test("collects raw events for each tool block", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_raw", name: "tool" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: '{"a":1}' },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result[0].rawEvents).toHaveLength(3);
    expect(result[0].rawEvents[0].event).toBe("content_block_start");
    expect(result[0].rawEvents[1].event).toBe("content_block_delta");
    expect(result[0].rawEvents[2].event).toBe("content_block_stop");
  });

  test("handles nested JSON in arguments", () => {
    const events: SSEEvent[] = [
      sse("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "toolu_nested", name: "complex" },
      }),
      sse("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: {
          type: "input_json_delta",
          partial_json: '{"config":{"nested":{"deep":true}},"items":["a","b"]}',
        },
      }),
      sse("content_block_stop", { type: "content_block_stop", index: 0 }),
    ];

    const result = extractToolCallsFromAnthropicStream(events);
    expect(result[0].arguments).toEqual({
      config: { nested: { deep: true } },
      items: ["a", "b"],
    });
  });
});
