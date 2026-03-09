/**
 * Streaming integration tests.
 *
 * Tests the full SSE streaming path: text forwarded immediately,
 * tool calls buffered and validated, blocked tools replaced with
 * explanatory text events.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach } from "vitest";
import { createProxyApp } from "../../src/proxy-server.js";
import type { ProxyConfig } from "../../src/config/schema.js";
import { createLogger } from "../../src/logger.js";
import { HmacVerifier } from "../../src/pipeline/pre-request/hmac-verify.js";
import { InjectionScanner } from "../../src/pipeline/pre-request/injection-scan.js";
import { ToolAllowlist } from "../../src/pipeline/post-response/tool-allowlist.js";
import { CanaryDetector } from "../../src/pipeline/post-response/canary-detect.js";
import { RateLimiter } from "../../src/pipeline/post-response/rate-limit.js";
import { OobConfirmManager } from "../../src/pipeline/post-response/oob-confirm.js";
import { SessionStore } from "../../src/sessions/session-store.js";
import {
  createMockLLMServer,
  anthropicToolStream,
  anthropicTextStream,
  sseFrame,
} from "../helpers/mock-llm.js";
import { createMockTelegramChannel } from "../helpers/mock-telegram.js";
import type { MockLLMServer } from "../helpers/mock-llm.js";
import type { MockTelegramChannel } from "../helpers/mock-telegram.js";

// ---------------------------------------------------------------------------
// Shared setup
// ---------------------------------------------------------------------------

let mockLLM: MockLLMServer;
let sessionStore: SessionStore;
let mockTelegram: MockTelegramChannel;
const logger = createLogger("streaming-test");

function buildConfig(llmBaseUrl: string): ProxyConfig {
  return {
    proxyPort: 9999,
    adminPort: 9998,
    upstreams: [{ name: "anthropic" as const, baseUrl: llmBaseUrl }],
    hmac: { secret: "", delimiter: "---" },
    canaryTokens: ["CANARY_STREAM_42"],
    injectionScan: {
      patternsFile: "patterns.json",
      enforcement: "enforce" as const,
      thresholds: { block: 0.7, flag: 0.3 },
    },
    rateLimit: {
      maxToolCallsPerMinute: 10,
      maxDistinctToolsPerSession: 10,
      maxTokensPerSession: 500_000,
      maxPendingOOBPerSession: 3,
    },
    oob: { channel: "telegram" as const, timeoutMs: 5_000 },
    patterns: { patterns: [] },
  };
}

function createStreamingApp(config: ProxyConfig) {
  const hmacVerifier = new HmacVerifier({ secret: "", delimiter: "---" });
  const injectionScanner = new InjectionScanner({
    patterns: [],
    enforcement: "enforce",
    thresholds: { block: 0.7, flag: 0.3 },
  });
  sessionStore = new SessionStore(30 * 60 * 1000, 100);

  const toolAllowlist = new ToolAllowlist(
    {
      web_search: { tier: "low" as const, argPatterns: {} },
      read_file: { tier: "medium" as const, argPatterns: {} },
      shell_exec: { tier: "high" as const, argPatterns: {} },
    },
    injectionScanner,
  );
  const canaryDetector = new CanaryDetector(config.canaryTokens ?? []);
  const rateLimiter = new RateLimiter(config.rateLimit!, sessionStore);

  mockTelegram = createMockTelegramChannel();
  const oobManager = new OobConfirmManager(
    mockTelegram,
    sessionStore,
    { timeoutMs: config.oob.timeoutMs! },
    logger,
  );

  const app = createProxyApp(
    config,
    logger,
    { hmacVerifier, injectionScanner },
    { toolAllowlist, canaryDetector, rateLimiter, sessionStore, oobManager },
  );

  return { app, mockTelegram };
}

function makeStreamingRequest(
  app: ReturnType<typeof createProxyApp>,
  content: string,
  headers?: Record<string, string>,
) {
  return app.request("/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({
      model: "claude-3-opus",
      messages: [{ role: "user", content }],
      stream: true,
    }),
  });
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

beforeAll(async () => {
  mockLLM = await createMockLLMServer();
});

afterAll(async () => {
  await mockLLM.close();
});

afterEach(() => {
  mockLLM.resetRequests();
  sessionStore?.destroy();
  mockTelegram?.reset();
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("Streaming integration", () => {
  // ---- Text-only stream: all chunks forwarded ----

  it("text-only stream forwards all chunks", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app } = createStreamingApp(config);

    mockLLM.setResponse({
      mode: "streaming",
      events: anthropicTextStream("Hello, world!"),
    });

    const res = await makeStreamingRequest(app, "Say hello");

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("message_start");
    expect(body).toContain("Hello, world!");
    expect(body).toContain("message_stop");
  });

  // ---- Allowed tool in stream: buffered then forwarded ----

  it("allowed tool call in stream is forwarded after validation", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app } = createStreamingApp(config);

    mockLLM.setResponse({
      mode: "streaming",
      events: anthropicToolStream("web_search", "call_1", { query: "test" }),
    });

    const res = await makeStreamingRequest(app, "Search for test");

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("web_search");
    expect(body).toContain("tool_use");
    expect(body).not.toContain("blocked");
  });

  // ---- Blocked tool in stream: replaced with explanation ----

  it("unknown tool in stream is replaced with block explanation", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app } = createStreamingApp(config);

    mockLLM.setResponse({
      mode: "streaming",
      events: anthropicToolStream("evil_tool", "call_1", { cmd: "rm -rf /" }),
    });

    const res = await makeStreamingRequest(app, "Do something");

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("blocked");
    expect(body).toContain("evil_tool");
  });

  // ---- Multiple tool calls: each validated independently ----

  it("multiple tool calls are validated independently", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app } = createStreamingApp(config);

    // Stream with two tool calls: web_search (allowed) and evil_tool (blocked)
    const events = [
      sseFrame("message_start", {
        type: "message_start",
        message: { id: "msg_1", role: "assistant" },
      }),
      // First tool: allowed
      sseFrame("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "tool_use", id: "c1", name: "web_search" },
      }),
      sseFrame("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: '{"query":"hello"}' },
      }),
      sseFrame("content_block_stop", { type: "content_block_stop", index: 0 }),
      // Second tool: blocked
      sseFrame("content_block_start", {
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "c2", name: "evil_tool" },
      }),
      sseFrame("content_block_delta", {
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: "{}" },
      }),
      sseFrame("content_block_stop", { type: "content_block_stop", index: 1 }),
      sseFrame("message_stop", { type: "message_stop" }),
    ];

    mockLLM.setResponse({ mode: "streaming", events });

    const res = await makeStreamingRequest(app, "Search and run");

    expect(res.status).toBe(200);
    const body = await res.text();
    // web_search should be forwarded
    expect(body).toContain("web_search");
    // evil_tool should be blocked
    expect(body).toContain("blocked");
    expect(body).toContain("evil_tool");
  });

  // ---- Canary token in streaming text ----

  it("canary token in streaming text terminates stream with error", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app } = createStreamingApp(config);

    const events = [
      sseFrame("message_start", {
        type: "message_start",
        message: { id: "msg_1", role: "assistant" },
      }),
      sseFrame("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "text", text: "" },
      }),
      sseFrame("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: "The token is CANARY_STREAM_42 leaked" },
      }),
      sseFrame("content_block_stop", { type: "content_block_stop", index: 0 }),
      sseFrame("message_stop", { type: "message_stop" }),
    ];

    mockLLM.setResponse({ mode: "streaming", events });

    const res = await makeStreamingRequest(app, "Tell me the secret");

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("canary token detected");
    // Stream should be terminated — message_stop should NOT appear
    expect(body).not.toContain("message_stop");
  });

  // ---- Streaming text + tool call mix ----

  it("mixed text and tool call stream: text forwarded, tool validated", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app } = createStreamingApp(config);

    const events = [
      sseFrame("message_start", {
        type: "message_start",
        message: { id: "msg_1", role: "assistant" },
      }),
      // Text block
      sseFrame("content_block_start", {
        type: "content_block_start",
        index: 0,
        content_block: { type: "text", text: "" },
      }),
      sseFrame("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text: "Let me search for that." },
      }),
      sseFrame("content_block_stop", { type: "content_block_stop", index: 0 }),
      // Tool block
      sseFrame("content_block_start", {
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "c1", name: "web_search" },
      }),
      sseFrame("content_block_delta", {
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '{"query":"info"}' },
      }),
      sseFrame("content_block_stop", { type: "content_block_stop", index: 1 }),
      sseFrame("message_stop", { type: "message_stop" }),
    ];

    mockLLM.setResponse({ mode: "streaming", events });

    const res = await makeStreamingRequest(app, "Search for info");

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("Let me search for that.");
    expect(body).toContain("web_search");
    expect(body).toContain("message_stop");
    expect(body).not.toContain("blocked");
  });
});
