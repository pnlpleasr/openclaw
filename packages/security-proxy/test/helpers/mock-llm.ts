/**
 * Mock LLM server for integration tests.
 *
 * A lightweight Hono server that impersonates Anthropic/OpenAI APIs,
 * returning configurable responses (text, tool calls, streaming SSE,
 * canary injection). Runs on an ephemeral port.
 */

import { Hono } from "hono";
import { serve } from "@hono/node-server";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type MockResponse = {
  /** "streaming" sends SSE events; "json" sends a single JSON body */
  mode: "streaming" | "json";
  /** HTTP status code (default 200) */
  status?: number;
  /** For mode "json": the response body object */
  body?: Record<string, unknown>;
  /** For mode "streaming": array of SSE event strings */
  events?: string[];
};

export type MockLLMServer = {
  /** Base URL including port, e.g. "http://127.0.0.1:54321" */
  baseUrl: string;
  /** Shut down the server */
  close: () => Promise<void>;
  /** Override the next response (otherwise returns a default text response) */
  setResponse: (response: MockResponse) => void;
  /** Returns all request bodies received so far */
  getRequests: () => unknown[];
  /** Reset captured requests */
  resetRequests: () => void;
};

// ---------------------------------------------------------------------------
// SSE Helpers
// ---------------------------------------------------------------------------

export function sseFrame(
  eventType: string,
  data: Record<string, unknown>,
): string {
  return `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
}

/** Build an Anthropic-style streaming text response */
export function anthropicTextStream(text: string): string[] {
  return [
    sseFrame("message_start", {
      type: "message_start",
      message: { id: "msg_mock", role: "assistant", model: "claude-3-opus" },
    }),
    sseFrame("content_block_start", {
      type: "content_block_start",
      index: 0,
      content_block: { type: "text", text: "" },
    }),
    sseFrame("content_block_delta", {
      type: "content_block_delta",
      index: 0,
      delta: { type: "text_delta", text },
    }),
    sseFrame("content_block_stop", {
      type: "content_block_stop",
      index: 0,
    }),
    sseFrame("message_stop", { type: "message_stop" }),
  ];
}

/** Build an Anthropic-style streaming tool-call response */
export function anthropicToolStream(
  toolName: string,
  toolId: string,
  args: Record<string, unknown>,
): string[] {
  return [
    sseFrame("message_start", {
      type: "message_start",
      message: { id: "msg_mock", role: "assistant", model: "claude-3-opus" },
    }),
    sseFrame("content_block_start", {
      type: "content_block_start",
      index: 0,
      content_block: { type: "tool_use", id: toolId, name: toolName },
    }),
    sseFrame("content_block_delta", {
      type: "content_block_delta",
      index: 0,
      delta: { type: "input_json_delta", partial_json: JSON.stringify(args) },
    }),
    sseFrame("content_block_stop", {
      type: "content_block_stop",
      index: 0,
    }),
    sseFrame("message_stop", { type: "message_stop" }),
  ];
}

/** Build an Anthropic-style non-streaming JSON response with tool calls */
export function anthropicJsonResponse(
  content: Array<Record<string, unknown>>,
): Record<string, unknown> {
  return {
    id: "msg_mock",
    type: "message",
    role: "assistant",
    model: "claude-3-opus",
    content,
  };
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

export async function createMockLLMServer(): Promise<MockLLMServer> {
  let nextResponse: MockResponse = {
    mode: "json",
    body: anthropicJsonResponse([{ type: "text", text: "Hello from mock LLM" }]),
  };
  const capturedRequests: unknown[] = [];

  const app = new Hono();

  // Catch-all: capture request and return configured response
  app.all("/*", async (c) => {
    const body = await c.req.json().catch(() => null);
    capturedRequests.push(body);

    const resp = nextResponse;
    const status = resp.status ?? 200;

    if (resp.mode === "streaming" && resp.events) {
      const encoder = new TextEncoder();
      const stream = new ReadableStream({
        start(controller) {
          for (const event of resp.events!) {
            controller.enqueue(encoder.encode(event));
          }
          controller.close();
        },
      });
      return new Response(stream, {
        status,
        headers: { "content-type": "text/event-stream" },
      });
    }

    return c.json(resp.body ?? {}, status as 200);
  });

  // Use port 0 to get an ephemeral port
  const server = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: 0 });

  // Extract the assigned port
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    baseUrl,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
    setResponse: (response) => {
      nextResponse = response;
    },
    getRequests: () => [...capturedRequests],
    resetRequests: () => {
      capturedRequests.length = 0;
    },
  };
}
