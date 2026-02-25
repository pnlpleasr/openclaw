/**
 * SSE (Server-Sent Events) stream parser and serializer.
 *
 * Provides a TransformStream-based parser that converts a stream of raw text
 * chunks into structured SSEEvent objects, handling arbitrary chunk boundaries
 * correctly. Also provides a serializer for faithful event forwarding.
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type SSEEvent = {
  /** The event type (from "event:" field). */
  event?: string;
  /** The data content (from "data:" field, possibly multi-line joined with \n). */
  data: string;
  /** Optional event ID (from "id:" field). */
  id?: string;
  /** The raw text of the complete event (for faithful forwarding). */
  raw: string;
};

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/**
 * Create a TransformStream that parses raw SSE text chunks into SSEEvent objects.
 *
 * The parser:
 * - Takes string chunks as input (the raw HTTP response body decoded to string)
 * - Outputs SSEEvent objects, one per event block
 * - Events are delimited by blank lines (\n\n)
 * - Handles chunk boundaries correctly: an event may span multiple input chunks
 * - Multiple `data:` lines within one event are joined with `\n`
 * - Comment lines (starting with `:`) are included in `raw` but not parsed as fields
 * - When data is `[DONE]`, emits a done sentinel event
 */
export function createSSEParser(): TransformStream<string, SSEEvent> {
  let buffer = "";

  return new TransformStream<string, SSEEvent>({
    transform(chunk, controller) {
      buffer += chunk;

      // Process all complete events in the buffer.
      // Events are separated by blank lines (\n\n).
      let boundary: number;
      while ((boundary = buffer.indexOf("\n\n")) !== -1) {
        const rawBlock = buffer.slice(0, boundary + 2); // Include the \n\n
        buffer = buffer.slice(boundary + 2);

        const event = parseEventBlock(rawBlock);
        if (event) {
          controller.enqueue(event);
        }
      }
    },

    flush(controller) {
      // If there's any remaining content in the buffer after the stream closes,
      // try to parse it as a final event.
      if (buffer.trim().length > 0) {
        const event = parseEventBlock(buffer);
        if (event) {
          controller.enqueue(event);
        }
      }
    },
  });
}

/**
 * Parse a single SSE event block (text between blank-line delimiters) into
 * an SSEEvent object.
 *
 * Returns null if the block contains no data field (e.g. comment-only blocks).
 */
function parseEventBlock(rawBlock: string): SSEEvent | null {
  const lines = rawBlock.split("\n");

  let eventType: string | undefined;
  let id: string | undefined;
  const dataLines: string[] = [];

  for (const line of lines) {
    // Skip empty lines (they are the event delimiter)
    if (line === "") continue;

    // Comment lines: start with `:` (keepalives, etc.)
    // Included in raw but not parsed.
    if (line.startsWith(":")) continue;

    // Parse field: value pairs
    const colonIndex = line.indexOf(":");
    if (colonIndex === -1) {
      // Line with no colon - per SSE spec, treat the whole line as field name
      // with empty value. Not common in LLM streams.
      continue;
    }

    const field = line.slice(0, colonIndex);
    // Value starts after the colon. If there's a space after the colon, skip it.
    let value = line.slice(colonIndex + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }

    switch (field) {
      case "event":
        eventType = value;
        break;
      case "data":
        dataLines.push(value);
        break;
      case "id":
        id = value;
        break;
      // "retry" and unknown fields are ignored per SSE spec
    }
  }

  // If there were no data lines, this block has no event to emit
  if (dataLines.length === 0) {
    return null;
  }

  const data = dataLines.join("\n");

  // Handle the [DONE] sentinel used by OpenAI-style streams
  if (data === "[DONE]") {
    return {
      event: "done",
      data: "[DONE]",
      raw: rawBlock,
    };
  }

  return {
    event: eventType,
    data,
    id,
    raw: rawBlock,
  };
}

// ---------------------------------------------------------------------------
// Serializer
// ---------------------------------------------------------------------------

/**
 * Serialize an SSEEvent back to raw SSE text.
 *
 * Uses `event.raw` if available (for faithful forwarding without modification).
 * Otherwise, reconstructs the SSE text from the structured fields.
 */
export function serializeSSEEvent(event: SSEEvent): string {
  // Prefer the raw representation for faithful forwarding
  if (event.raw) {
    return event.raw;
  }

  // Reconstruct from fields
  let result = "";

  if (event.event) {
    result += `event: ${event.event}\n`;
  }

  if (event.id) {
    result += `id: ${event.id}\n`;
  }

  // Split multi-line data back into separate data: lines
  const dataLines = event.data.split("\n");
  for (const line of dataLines) {
    result += `data: ${line}\n`;
  }

  // Terminate with blank line
  result += "\n";

  return result;
}
