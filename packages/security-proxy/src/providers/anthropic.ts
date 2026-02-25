/**
 * Anthropic API normalizer.
 *
 * Converts Anthropic request/response formats into the common
 * NormalizedRequest and NormalizedToolCall types for provider-agnostic
 * security checks.
 */

import type { NormalizedRequest, NormalizedToolCall } from "./types.js";
import type { SSEEvent } from "../streaming/sse-parser.js";

// ---------------------------------------------------------------------------
// Request normalization
// ---------------------------------------------------------------------------

/**
 * Normalize an Anthropic API request body into a NormalizedRequest.
 *
 * Anthropic format:
 * - system prompt: `body.system` (string or array of content blocks)
 * - messages: `body.messages` (array of `{ role, content }`)
 * - model: `body.model`
 * - stream: `body.stream` (boolean)
 */
export function normalizeAnthropicRequest(
  body: Record<string, unknown>,
): NormalizedRequest {
  // Extract system prompt
  let systemPrompt: string | undefined;
  if (typeof body.system === "string") {
    systemPrompt = body.system;
  } else if (Array.isArray(body.system)) {
    // Anthropic supports system as an array of content blocks:
    // [{ type: "text", text: "..." }, ...]
    systemPrompt = (body.system as Array<Record<string, unknown>>)
      .filter((block) => block.type === "text" && typeof block.text === "string")
      .map((block) => block.text as string)
      .join("\n");
    if (systemPrompt === "") {
      systemPrompt = undefined;
    }
  }

  // Extract messages, flattening content blocks to text
  const rawMessages = Array.isArray(body.messages)
    ? (body.messages as Array<Record<string, unknown>>)
    : [];

  const userMessages = rawMessages.map((msg) => ({
    role: typeof msg.role === "string" ? msg.role : "unknown",
    content: flattenContent(msg.content),
  }));

  return {
    provider: "anthropic",
    systemPrompt,
    userMessages,
    model: typeof body.model === "string" ? body.model : "unknown",
    stream: body.stream === true,
    raw: body,
  };
}

/**
 * Flatten an Anthropic message content field to a plain string.
 *
 * Content can be:
 * - A string (pass through)
 * - An array of content blocks: [{ type: "text", text: "..." }, ...]
 */
function flattenContent(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (Array.isArray(content)) {
    return (content as Array<Record<string, unknown>>)
      .filter((block) => block.type === "text" && typeof block.text === "string")
      .map((block) => block.text as string)
      .join("\n");
  }
  return "";
}

// ---------------------------------------------------------------------------
// Non-streaming response extraction
// ---------------------------------------------------------------------------

/**
 * Extract tool calls from a non-streaming Anthropic response body.
 *
 * Anthropic non-streaming response format:
 * ```json
 * {
 *   "content": [
 *     { "type": "text", "text": "..." },
 *     { "type": "tool_use", "id": "toolu_xxx", "name": "tool_name", "input": {...} }
 *   ]
 * }
 * ```
 */
export function extractToolCallsFromAnthropicResponse(
  body: Record<string, unknown>,
): NormalizedToolCall[] {
  const content = Array.isArray(body.content)
    ? (body.content as Array<Record<string, unknown>>)
    : [];

  return content
    .filter((block) => block.type === "tool_use")
    .map((block) => ({
      id: typeof block.id === "string" ? block.id : "",
      name: typeof block.name === "string" ? block.name : "",
      arguments:
        block.input !== null &&
        typeof block.input === "object" &&
        !Array.isArray(block.input)
          ? (block.input as Record<string, unknown>)
          : {},
      rawEvents: [],
    }));
}

// ---------------------------------------------------------------------------
// Streaming response extraction
// ---------------------------------------------------------------------------

/**
 * Extract tool calls from a sequence of Anthropic SSE events.
 *
 * Anthropic streaming tool call events:
 * 1. `content_block_start` with `content_block.type === "tool_use"` - provides id and name
 * 2. `content_block_delta` (repeated) with `delta.type === "input_json_delta"` - partial JSON
 * 3. `content_block_stop` - end of the block
 *
 * Events are correlated by the `index` field.
 */
export function extractToolCallsFromAnthropicStream(
  events: SSEEvent[],
): NormalizedToolCall[] {
  // Group events by block index for tool_use blocks
  const toolBlocks = new Map<
    number,
    {
      id: string;
      name: string;
      partialJsonChunks: string[];
      rawEvents: Array<{ event?: string; data: string; raw: string }>;
    }
  >();

  for (const event of events) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(event.data) as Record<string, unknown>;
    } catch {
      continue;
    }

    const type = parsed.type;
    const index = typeof parsed.index === "number" ? parsed.index : -1;

    if (type === "content_block_start" && index >= 0) {
      const contentBlock = parsed.content_block as
        | Record<string, unknown>
        | undefined;
      if (contentBlock?.type === "tool_use") {
        toolBlocks.set(index, {
          id: typeof contentBlock.id === "string" ? contentBlock.id : "",
          name: typeof contentBlock.name === "string" ? contentBlock.name : "",
          partialJsonChunks: [],
          rawEvents: [{ event: event.event, data: event.data, raw: event.raw }],
        });
      }
    } else if (type === "content_block_delta" && index >= 0) {
      const block = toolBlocks.get(index);
      if (block) {
        block.rawEvents.push({
          event: event.event,
          data: event.data,
          raw: event.raw,
        });
        const delta = parsed.delta as Record<string, unknown> | undefined;
        if (delta?.type === "input_json_delta" && typeof delta.partial_json === "string") {
          block.partialJsonChunks.push(delta.partial_json);
        }
      }
    } else if (type === "content_block_stop" && index >= 0) {
      const block = toolBlocks.get(index);
      if (block) {
        block.rawEvents.push({
          event: event.event,
          data: event.data,
          raw: event.raw,
        });
      }
    }
  }

  // Convert grouped blocks to NormalizedToolCall, preserving index order
  const sortedIndices = Array.from(toolBlocks.keys()).sort((a, b) => a - b);

  return sortedIndices.map((index) => {
    const block = toolBlocks.get(index)!;
    const concatenatedJson = block.partialJsonChunks.join("");

    let args: Record<string, unknown> = {};
    if (concatenatedJson.length > 0) {
      try {
        args = JSON.parse(concatenatedJson) as Record<string, unknown>;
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
