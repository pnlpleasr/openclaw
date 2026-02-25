/**
 * OpenAI API normalizer.
 *
 * Converts OpenAI request/response formats into the common
 * NormalizedRequest and NormalizedToolCall types for provider-agnostic
 * security checks.
 */

import type { NormalizedRequest, NormalizedToolCall } from "./types.js";
import type { SSEEvent } from "../streaming/sse-parser.js";

// ---------------------------------------------------------------------------
// Request normalization
// ---------------------------------------------------------------------------

/**
 * Normalize an OpenAI API request body into a NormalizedRequest.
 *
 * OpenAI format:
 * - system prompt: first message with `role === "system"` (or "developer")
 * - messages: `body.messages` (rest of them)
 * - model: `body.model`
 * - stream: `body.stream` (boolean)
 */
export function normalizeOpenAIRequest(
  body: Record<string, unknown>,
): NormalizedRequest {
  const rawMessages = Array.isArray(body.messages)
    ? (body.messages as Array<Record<string, unknown>>)
    : [];

  // Extract system prompt from the first system message
  let systemPrompt: string | undefined;
  const nonSystemMessages: Array<{ role: string; content: string }> = [];

  for (const msg of rawMessages) {
    const role = typeof msg.role === "string" ? msg.role : "unknown";
    const content = flattenOpenAIContent(msg.content);

    if (
      (role === "system" || role === "developer") &&
      systemPrompt === undefined
    ) {
      systemPrompt = content;
    } else {
      nonSystemMessages.push({ role, content });
    }
  }

  return {
    provider: "openai",
    systemPrompt,
    userMessages: nonSystemMessages,
    model: typeof body.model === "string" ? body.model : "unknown",
    stream: body.stream === true,
    raw: body,
  };
}

/**
 * Flatten an OpenAI message content field to a plain string.
 *
 * Content can be:
 * - A string (pass through)
 * - An array of content parts: [{ type: "text", text: "..." }, ...]
 * - null/undefined (empty string)
 */
function flattenOpenAIContent(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (Array.isArray(content)) {
    return (content as Array<Record<string, unknown>>)
      .filter((part) => part.type === "text" && typeof part.text === "string")
      .map((part) => part.text as string)
      .join("\n");
  }
  return "";
}

// ---------------------------------------------------------------------------
// Non-streaming response extraction
// ---------------------------------------------------------------------------

/**
 * Extract tool calls from a non-streaming OpenAI response body.
 *
 * OpenAI non-streaming response format:
 * ```json
 * {
 *   "choices": [{
 *     "message": {
 *       "tool_calls": [{
 *         "id": "call_xxx",
 *         "type": "function",
 *         "function": { "name": "tool_name", "arguments": "{...}" }
 *       }]
 *     }
 *   }]
 * }
 * ```
 */
export function extractToolCallsFromOpenAIResponse(
  body: Record<string, unknown>,
): NormalizedToolCall[] {
  const choices = Array.isArray(body.choices)
    ? (body.choices as Array<Record<string, unknown>>)
    : [];

  if (choices.length === 0) return [];

  const message = choices[0].message as Record<string, unknown> | undefined;
  if (!message) return [];

  const toolCalls = Array.isArray(message.tool_calls)
    ? (message.tool_calls as Array<Record<string, unknown>>)
    : [];

  return toolCalls.map((tc) => {
    const fn = tc.function as Record<string, unknown> | undefined;
    const argsStr = typeof fn?.arguments === "string" ? fn.arguments : "{}";

    let args: Record<string, unknown> = {};
    try {
      args = JSON.parse(argsStr) as Record<string, unknown>;
    } catch {
      // Malformed JSON - return empty object
      args = {};
    }

    return {
      id: typeof tc.id === "string" ? tc.id : "",
      name: typeof fn?.name === "string" ? fn.name : "",
      arguments: args,
      rawEvents: [],
    };
  });
}

// ---------------------------------------------------------------------------
// Streaming response extraction
// ---------------------------------------------------------------------------

/**
 * Extract tool calls from a sequence of OpenAI SSE events.
 *
 * OpenAI streaming tool call events arrive as:
 * ```json
 * {
 *   "choices": [{
 *     "delta": {
 *       "tool_calls": [{
 *         "index": 0,
 *         "id": "call_xxx",        // present in first delta only
 *         "type": "function",       // present in first delta only
 *         "function": {
 *           "name": "tool_name",    // present in first delta only
 *           "arguments": "..."      // partial JSON, incremental chunks
 *         }
 *       }]
 *     }
 *   }]
 * }
 * ```
 *
 * Tool calls are correlated by the `index` field within the `tool_calls` array.
 */
export function extractToolCallsFromOpenAIStream(
  events: SSEEvent[],
): NormalizedToolCall[] {
  const toolBlocks = new Map<
    number,
    {
      id: string;
      name: string;
      argumentChunks: string[];
      rawEvents: Array<{ event?: string; data: string; raw: string }>;
    }
  >();

  for (const event of events) {
    // Skip [DONE] sentinel
    if (event.data === "[DONE]") continue;

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(event.data) as Record<string, unknown>;
    } catch {
      continue;
    }

    const choices = Array.isArray(parsed.choices)
      ? (parsed.choices as Array<Record<string, unknown>>)
      : [];

    if (choices.length === 0) continue;

    const delta = choices[0].delta as Record<string, unknown> | undefined;
    if (!delta) continue;

    const toolCalls = Array.isArray(delta.tool_calls)
      ? (delta.tool_calls as Array<Record<string, unknown>>)
      : [];

    for (const tc of toolCalls) {
      const index = typeof tc.index === "number" ? tc.index : -1;
      if (index < 0) continue;

      if (!toolBlocks.has(index)) {
        toolBlocks.set(index, {
          id: "",
          name: "",
          argumentChunks: [],
          rawEvents: [],
        });
      }

      const block = toolBlocks.get(index)!;
      block.rawEvents.push({
        event: event.event,
        data: event.data,
        raw: event.raw,
      });

      // First delta provides id, type, and function.name
      if (typeof tc.id === "string") {
        block.id = tc.id;
      }

      const fn = tc.function as Record<string, unknown> | undefined;
      if (fn) {
        if (typeof fn.name === "string") {
          block.name = fn.name;
        }
        if (typeof fn.arguments === "string") {
          block.argumentChunks.push(fn.arguments);
        }
      }
    }
  }

  // Convert grouped blocks to NormalizedToolCall, preserving index order
  const sortedIndices = Array.from(toolBlocks.keys()).sort((a, b) => a - b);

  return sortedIndices.map((index) => {
    const block = toolBlocks.get(index)!;
    const concatenatedArgs = block.argumentChunks.join("");

    let args: Record<string, unknown> = {};
    if (concatenatedArgs.length > 0) {
      try {
        args = JSON.parse(concatenatedArgs) as Record<string, unknown>;
      } catch {
        // Malformed JSON from partial chunks - return empty object
        args = {};
      }
    }

    return {
      id: block.id,
      name: block.name,
      arguments: args,
      rawEvents: block.rawEvents,
    };
  });
}
