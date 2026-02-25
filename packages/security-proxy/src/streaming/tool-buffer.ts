/**
 * Tool-call buffering for streaming SSE events.
 *
 * Accumulates SSE events belonging to a single `tool_use` content block until
 * the block is complete (`content_block_stop`), then assembles a
 * NormalizedToolCall with the full JSON arguments and all raw events.
 *
 * Non-tool events pass through immediately ("forward").  Events that belong to
 * a tool_use block are held ("buffer") until the block ends, at which point
 * the buffer emits a "complete" action carrying the assembled tool call.
 *
 * Multiple tool_use blocks can be buffered concurrently — each is tracked
 * independently by its Anthropic-style `index` field.
 */

import type { SSEEvent } from "./sse-parser.js";
import type { NormalizedToolCall } from "../providers/types.js";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/** The caller should forward this event to the client as-is. */
export type ForwardAction = { type: "forward" };

/** The event has been buffered internally; the caller should not emit it yet. */
export type BufferAction = { type: "buffer" };

/** A tool_use block is complete. Carries the assembled tool call and all
 *  buffered SSE events that composed it. */
export type CompleteAction = {
  type: "complete";
  toolCall: NormalizedToolCall;
  bufferedEvents: SSEEvent[];
};

export type ToolBufferAction = ForwardAction | BufferAction | CompleteAction;

// ---------------------------------------------------------------------------
// Internal per-block state
// ---------------------------------------------------------------------------

type BlockState = {
  id: string;
  name: string;
  jsonChunks: string[];
  events: SSEEvent[];
};

// ---------------------------------------------------------------------------
// ToolBuffer
// ---------------------------------------------------------------------------

export class ToolBuffer {
  /** Active blocks keyed by their content-block `index`. */
  private activeBlocks = new Map<number, BlockState>();

  // -------------------------------------------------------------------------
  // Public API
  // -------------------------------------------------------------------------

  /**
   * Process a single SSE event and return what the caller should do with it.
   *
   * - `"forward"` — not part of a tool_use block; pass it straight to the
   *   client.
   * - `"buffer"` — belongs to an in-progress tool_use block; do nothing yet.
   * - `"complete"` — a tool_use block has finished; the caller should validate
   *   the assembled `NormalizedToolCall` and then either flush or drop the
   *   buffered events.
   */
  onEvent(event: SSEEvent): ToolBufferAction {
    const data = this.tryParseData(event);
    if (!data) return { type: "forward" };

    // ----- content_block_start (tool_use) → begin buffering -----
    if (
      data.type === "content_block_start" &&
      data.content_block?.type === "tool_use"
    ) {
      this.activeBlocks.set(data.index, {
        id: data.content_block.id,
        name: data.content_block.name,
        jsonChunks: [],
        events: [event],
      });
      return { type: "buffer" };
    }

    // ----- content_block_delta for an active tool block → accumulate -----
    if (data.type === "content_block_delta" && this.activeBlocks.has(data.index)) {
      const block = this.activeBlocks.get(data.index)!;
      block.events.push(event);
      if (
        data.delta?.type === "input_json_delta" &&
        data.delta.partial_json != null
      ) {
        block.jsonChunks.push(data.delta.partial_json);
      }
      return { type: "buffer" };
    }

    // ----- content_block_stop for an active tool block → assemble & emit -----
    if (data.type === "content_block_stop" && this.activeBlocks.has(data.index)) {
      const block = this.activeBlocks.get(data.index)!;
      block.events.push(event);
      this.activeBlocks.delete(data.index);

      const jsonStr = block.jsonChunks.join("");
      let args: Record<string, unknown> = {};
      try {
        args = JSON.parse(jsonStr || "{}");
      } catch {
        // Malformed JSON — default to empty object
      }

      return {
        type: "complete",
        toolCall: {
          id: block.id,
          name: block.name,
          arguments: args,
          rawEvents: block.events,
        },
        bufferedEvents: block.events,
      };
    }

    // ----- Everything else (text blocks, message events, etc.) → forward -----
    return { type: "forward" };
  }

  /** Whether any tool_use blocks are currently being buffered. */
  get isBuffering(): boolean {
    return this.activeBlocks.size > 0;
  }

  /** Discard all buffered state. */
  reset(): void {
    this.activeBlocks.clear();
  }

  // -------------------------------------------------------------------------
  // Internal helpers
  // -------------------------------------------------------------------------

  private tryParseData(event: SSEEvent): Record<string, any> | null {
    try {
      return JSON.parse(event.data);
    } catch {
      return null;
    }
  }
}
