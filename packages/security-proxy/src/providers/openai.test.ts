import { describe, test, expect } from "vitest";
import {
  normalizeOpenAIRequest,
  extractToolCallsFromOpenAIResponse,
  extractToolCallsFromOpenAIStream,
} from "./openai.js";
import type { SSEEvent } from "../streaming/sse-parser.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Create an SSEEvent from a data object (OpenAI streams usually have no event type). */
function sse(data: unknown): SSEEvent {
  const dataStr = typeof data === "string" ? data : JSON.stringify(data);
  return {
    data: dataStr,
    raw: `data: ${dataStr}\n\n`,
  };
}

/** Create an SSEEvent with an event type. */
function sseWithEvent(eventType: string, data: unknown): SSEEvent {
  const dataStr = typeof data === "string" ? data : JSON.stringify(data);
  return {
    event: eventType,
    data: dataStr,
    raw: `event: ${eventType}\ndata: ${dataStr}\n\n`,
  };
}

// ---------------------------------------------------------------------------
// normalizeOpenAIRequest
// ---------------------------------------------------------------------------

describe("normalizeOpenAIRequest", () => {
  test("extracts system prompt from first system message", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [
        { role: "system", content: "You are a helpful assistant." },
        { role: "user", content: "Hello" },
      ],
      stream: false,
    });

    expect(result.provider).toBe("openai");
    expect(result.systemPrompt).toBe("You are a helpful assistant.");
    expect(result.model).toBe("gpt-4o");
    expect(result.stream).toBe(false);
    expect(result.userMessages).toEqual([{ role: "user", content: "Hello" }]);
  });

  test("extracts system prompt from developer role message", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [
        { role: "developer", content: "System instructions here." },
        { role: "user", content: "Hi" },
      ],
    });

    expect(result.systemPrompt).toBe("System instructions here.");
    expect(result.userMessages).toEqual([{ role: "user", content: "Hi" }]);
  });

  test("handles missing system prompt", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [{ role: "user", content: "Hello" }],
    });

    expect(result.systemPrompt).toBeUndefined();
    expect(result.userMessages).toHaveLength(1);
  });

  test("extracts multiple messages with different roles", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [
        { role: "system", content: "Be helpful." },
        { role: "user", content: "What's 2+2?" },
        { role: "assistant", content: "4" },
        { role: "user", content: "Thanks!" },
      ],
      stream: true,
    });

    expect(result.stream).toBe(true);
    expect(result.systemPrompt).toBe("Be helpful.");
    expect(result.userMessages).toHaveLength(3);
    expect(result.userMessages[0]).toEqual({ role: "user", content: "What's 2+2?" });
    expect(result.userMessages[1]).toEqual({ role: "assistant", content: "4" });
    expect(result.userMessages[2]).toEqual({ role: "user", content: "Thanks!" });
  });

  test("only first system message becomes system prompt", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [
        { role: "system", content: "First system." },
        { role: "user", content: "Hello" },
        { role: "system", content: "Second system." },
      ],
    });

    expect(result.systemPrompt).toBe("First system.");
    // Second system message is kept as a regular message
    expect(result.userMessages).toHaveLength(2);
    expect(result.userMessages[1]).toEqual({
      role: "system",
      content: "Second system.",
    });
  });

  test("flattens content array in messages", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: "First part." },
            { type: "text", text: "Second part." },
          ],
        },
      ],
    });

    expect(result.userMessages[0].content).toBe("First part.\nSecond part.");
  });

  test("handles null content in messages", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [{ role: "assistant", content: null }],
    });

    expect(result.userMessages[0].content).toBe("");
  });

  test("preserves raw body in output", () => {
    const body = {
      model: "gpt-4o",
      messages: [{ role: "user", content: "Hi" }],
    };
    const result = normalizeOpenAIRequest(body);
    expect(result.raw).toBe(body);
  });

  test("defaults model to 'unknown' when missing", () => {
    const result = normalizeOpenAIRequest({
      messages: [{ role: "user", content: "Hi" }],
    });
    expect(result.model).toBe("unknown");
  });

  test("defaults stream to false when not present", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [],
    });
    expect(result.stream).toBe(false);
  });

  test("handles empty messages array", () => {
    const result = normalizeOpenAIRequest({
      model: "gpt-4o",
      messages: [],
    });

    expect(result.systemPrompt).toBeUndefined();
    expect(result.userMessages).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// extractToolCallsFromOpenAIResponse
// ---------------------------------------------------------------------------

describe("extractToolCallsFromOpenAIResponse", () => {
  test("extracts a single tool call", () => {
    const result = extractToolCallsFromOpenAIResponse({
      choices: [
        {
          message: {
            role: "assistant",
            tool_calls: [
              {
                id: "call_abc123",
                type: "function",
                function: {
                  name: "web_search",
                  arguments: '{"query":"weather SF"}',
                },
              },
            ],
          },
        },
      ],
    });

    expect(result).toHaveLength(1);
    expect(result[0].id).toBe("call_abc123");
    expect(result[0].name).toBe("web_search");
    expect(result[0].arguments).toEqual({ query: "weather SF" });
    expect(result[0].rawEvents).toEqual([]);
  });

  test("extracts multiple tool calls", () => {
    const result = extractToolCallsFromOpenAIResponse({
      choices: [
        {
          message: {
            tool_calls: [
              {
                id: "call_1",
                type: "function",
                function: {
                  name: "web_search",
                  arguments: '{"query":"weather"}',
                },
              },
              {
                id: "call_2",
                type: "function",
                function: {
                  name: "calculator",
                  arguments: '{"expression":"2+2"}',
                },
              },
            ],
          },
        },
      ],
    });

    expect(result).toHaveLength(2);
    expect(result[0].name).toBe("web_search");
    expect(result[1].name).toBe("calculator");
  });

  test("returns empty array for response without tool calls", () => {
    const result = extractToolCallsFromOpenAIResponse({
      choices: [
        {
          message: {
            role: "assistant",
            content: "Hello! How can I help?",
          },
        },
      ],
    });

    expect(result).toEqual([]);
  });

  test("returns empty array for empty choices", () => {
    const result = extractToolCallsFromOpenAIResponse({ choices: [] });
    expect(result).toEqual([]);
  });

  test("returns empty array when choices is missing", () => {
    const result = extractToolCallsFromOpenAIResponse({});
    expect(result).toEqual([]);
  });

  test("handles malformed arguments JSON gracefully", () => {
    const result = extractToolCallsFromOpenAIResponse({
      choices: [
        {
          message: {
            tool_calls: [
              {
                id: "call_bad",
                type: "function",
                function: {
                  name: "broken_tool",
                  arguments: "{not valid json",
                },
              },
            ],
          },
        },
      ],
    });

    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("handles tool call with empty arguments", () => {
    const result = extractToolCallsFromOpenAIResponse({
      choices: [
        {
          message: {
            tool_calls: [
              {
                id: "call_empty",
                type: "function",
                function: {
                  name: "get_time",
                  arguments: "{}",
                },
              },
            ],
          },
        },
      ],
    });

    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("handles nested JSON in arguments", () => {
    const result = extractToolCallsFromOpenAIResponse({
      choices: [
        {
          message: {
            tool_calls: [
              {
                id: "call_nested",
                type: "function",
                function: {
                  name: "complex_tool",
                  arguments: '{"config":{"nested":{"deep":true}},"items":["a","b"]}',
                },
              },
            ],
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
// extractToolCallsFromOpenAIStream
// ---------------------------------------------------------------------------

describe("extractToolCallsFromOpenAIStream", () => {
  test("extracts a single tool call from stream events", () => {
    const events: SSEEvent[] = [
      // First chunk: id, type, function name, start of arguments
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_abc123",
                  type: "function",
                  function: { name: "web_search", arguments: '{"query":' },
                },
              ],
            },
          },
        ],
      }),
      // Subsequent chunks: argument fragments
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  function: { arguments: '"weather' },
                },
              ],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  function: { arguments: ' SF"}' },
                },
              ],
            },
          },
        ],
      }),
      // Done sentinel
      sse("[DONE]"),
    ];

    const result = extractToolCallsFromOpenAIStream(events);

    expect(result).toHaveLength(1);
    expect(result[0].id).toBe("call_abc123");
    expect(result[0].name).toBe("web_search");
    expect(result[0].arguments).toEqual({ query: "weather SF" });
    expect(result[0].rawEvents).toHaveLength(3); // Excludes [DONE]
  });

  test("extracts multiple tool calls from stream", () => {
    const events: SSEEvent[] = [
      // Both tools arrive in the same chunk initially
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_1",
                  type: "function",
                  function: { name: "search", arguments: "" },
                },
              ],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  function: { arguments: '{"q":"test"}' },
                },
              ],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 1,
                  id: "call_2",
                  type: "function",
                  function: { name: "calc", arguments: "" },
                },
              ],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 1,
                  function: { arguments: '{"expr":"2+2"}' },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);

    expect(result).toHaveLength(2);
    expect(result[0].id).toBe("call_1");
    expect(result[0].name).toBe("search");
    expect(result[0].arguments).toEqual({ q: "test" });
    expect(result[1].id).toBe("call_2");
    expect(result[1].name).toBe("calc");
    expect(result[1].arguments).toEqual({ expr: "2+2" });
  });

  test("returns empty array for text-only stream", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: { role: "assistant", content: "" },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: { content: "Hello there!" },
          },
        ],
      }),
      sse("[DONE]"),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toEqual([]);
  });

  test("returns empty array for empty events", () => {
    const result = extractToolCallsFromOpenAIStream([]);
    expect(result).toEqual([]);
  });

  test("handles tool call with empty arguments", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_empty",
                  type: "function",
                  function: { name: "get_time", arguments: "{}" },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("handles malformed JSON gracefully", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_bad",
                  type: "function",
                  function: { name: "broken", arguments: '{"incomplete":' },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({});
  });

  test("skips events with unparseable data", () => {
    const events: SSEEvent[] = [
      { data: "not-json", raw: "data: not-json\n\n" },
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_ok",
                  type: "function",
                  function: { name: "tool", arguments: '{"ok":true}' },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({ ok: true });
  });

  test("collects raw events per tool call", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_raw",
                  type: "function",
                  function: { name: "tool", arguments: '{"a":' },
                },
              ],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  function: { arguments: "1}" },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result[0].rawEvents).toHaveLength(2);
  });

  test("handles many partial argument chunks", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_chunks",
                  type: "function",
                  function: { name: "tool", arguments: "{" },
                },
              ],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [{ index: 0, function: { arguments: '"ke' } }],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [{ index: 0, function: { arguments: 'y":' } }],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [{ index: 0, function: { arguments: '"val' } }],
            },
          },
        ],
      }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [{ index: 0, function: { arguments: 'ue"}' } }],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].arguments).toEqual({ key: "value" });
  });

  test("handles nested JSON in streamed arguments", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_nested",
                  type: "function",
                  function: {
                    name: "complex",
                    arguments:
                      '{"config":{"nested":{"deep":true}},"items":["a","b"]}',
                  },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result[0].arguments).toEqual({
      config: { nested: { deep: true } },
      items: ["a", "b"],
    });
  });

  test("skips [DONE] sentinel events", () => {
    const events: SSEEvent[] = [
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_done",
                  type: "function",
                  function: { name: "tool", arguments: '{"x":1}' },
                },
              ],
            },
          },
        ],
      }),
      { event: "done", data: "[DONE]", raw: "data: [DONE]\n\n" },
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].rawEvents).toHaveLength(1); // [DONE] not included
  });

  test("handles events with no choices", () => {
    const events: SSEEvent[] = [
      sse({ id: "chatcmpl-xxx", object: "chat.completion.chunk" }),
      sse({
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: "call_1",
                  type: "function",
                  function: { name: "tool", arguments: '{"a":1}' },
                },
              ],
            },
          },
        ],
      }),
    ];

    const result = extractToolCallsFromOpenAIStream(events);
    expect(result).toHaveLength(1);
    expect(result[0].name).toBe("tool");
  });
});
