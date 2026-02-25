/**
 * Streaming state machine for the security proxy.
 *
 * Sits between the SSE parser and the client.  Text content blocks pass
 * through immediately; tool_use content blocks are buffered until complete,
 * validated, and then either flushed (approved) or replaced with a synthetic
 * explanation (blocked).
 *
 * ```
 * Upstream LLM  ->  SSE Parser  ->  Stream Transformer  ->  Client
 *                                    |-- text events --> forward immediately
 *                                    `-- tool_use    --> buffer -> validate -> forward / block
 * ```
 *
 * An optional canary-token scanner can terminate the stream immediately if a
 * canary is detected inside a text delta.
 */

import type { SSEEvent } from "./sse-parser.js";
import type { NormalizedToolCall } from "../providers/types.js";
import { ToolBuffer } from "./tool-buffer.js";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export type ValidatorResult =
  | { action: "approve" }
  | { action: "block"; reason: string }
  | { action: "oob-pending"; requestId: string };

/**
 * An async function that decides whether a fully assembled tool call should
 * be forwarded to the client or blocked.
 */
export type ToolCallValidator = (
  toolCall: NormalizedToolCall,
) => Promise<ValidatorResult>;

export type StreamTransformerOptions = {
  /** Validates each assembled tool call (required). */
  validator: ToolCallValidator;
  /** Optional scanner that checks text deltas for canary tokens. */
  canaryScanner?: (text: string) => { detected: boolean; token?: string };
  /** Keep-alive interval in ms while waiting for OOB approval (default 15 000). */
  keepAliveIntervalMs?: number;
};

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

/**
 * Create a `TransformStream<SSEEvent, SSEEvent>` that routes text events
 * straight through and buffers tool_use blocks for validation.
 */
export function createStreamTransformer(
  opts: StreamTransformerOptions,
): TransformStream<SSEEvent, SSEEvent> {
  const buffer = new ToolBuffer();
  let keepAliveTimer: ReturnType<typeof setInterval> | null = null;

  return new TransformStream<SSEEvent, SSEEvent>({
    async transform(event, controller) {
      // ---- 1.  Canary-token scan on text deltas ----
      if (opts.canaryScanner) {
        const data = tryParse(event.data);
        if (
          data?.type === "content_block_delta" &&
          data.delta?.type === "text_delta"
        ) {
          const scan = opts.canaryScanner(data.delta.text ?? "");
          if (scan.detected) {
            controller.enqueue(
              makeSyntheticErrorEvent(
                "Response blocked: canary token detected",
              ),
            );
            controller.terminate();
            return;
          }
        }
      }

      // ---- 2.  Route through the tool buffer ----
      const action = buffer.onEvent(event);

      switch (action.type) {
        case "forward":
          controller.enqueue(event);
          break;

        case "buffer":
          // Accumulating — don't emit anything yet.
          break;

        case "complete": {
          // Tool call fully assembled — ask the validator.
          const result = await opts.validator(action.toolCall);

          switch (result.action) {
            case "approve":
              // Flush every buffered SSE event for this tool call.
              for (const buffered of action.bufferedEvents) {
                controller.enqueue(buffered);
              }
              break;

            case "block":
              // Replace the tool call with a synthetic text explanation.
              controller.enqueue(
                makeSyntheticTextEvent(
                  `[Security Proxy] Tool call "${action.toolCall.name}" was blocked: ${result.reason}`,
                ),
              );
              break;

            case "oob-pending":
              // Out-of-band approval is pending.  In the simple pipeline the
              // validator resolves to "approve" or "block" once OOB completes,
              // so this branch is provided for future extensibility.
              controller.enqueue(
                makeSyntheticTextEvent(
                  `[Security Proxy] Tool call "${action.toolCall.name}" is pending approval (request: ${result.requestId})`,
                ),
              );
              break;
          }
          break;
        }
      }
    },

    flush(_controller) {
      if (keepAliveTimer) clearInterval(keepAliveTimer);
      buffer.reset();
    },
  });
}

// ---------------------------------------------------------------------------
// Synthetic event helpers
// ---------------------------------------------------------------------------

/**
 * Build a synthetic `content_block_delta` SSE event containing a text
 * explanation.  Uses a high index (999) to avoid colliding with real content
 * blocks.
 */
export function makeSyntheticTextEvent(text: string): SSEEvent {
  const data = JSON.stringify({
    type: "content_block_delta",
    index: 999,
    delta: { type: "text_delta", text },
  });
  return {
    event: "content_block_delta",
    data,
    raw: `event: content_block_delta\ndata: ${data}\n\n`,
  };
}

/**
 * Build a synthetic SSE error event.
 */
export function makeSyntheticErrorEvent(message: string): SSEEvent {
  const data = JSON.stringify({
    type: "error",
    error: { type: "security_block", message },
  });
  return {
    event: "error",
    data,
    raw: `event: error\ndata: ${data}\n\n`,
  };
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function tryParse(s: string): Record<string, any> | null {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}
