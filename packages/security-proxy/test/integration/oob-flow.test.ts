/**
 * OOB (out-of-band) confirmation flow integration tests.
 *
 * Tests the Telegram approval/denial flow for high-tier tool calls
 * using the mock Telegram channel.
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
  anthropicJsonResponse,
  anthropicToolStream,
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
const logger = createLogger("oob-test");

function buildConfig(llmBaseUrl: string): ProxyConfig {
  return {
    proxyPort: 9999,
    adminPort: 9998,
    upstreams: [{ name: "anthropic" as const, baseUrl: llmBaseUrl }],
    hmac: { secret: "", delimiter: "---" },
    canaryTokens: [],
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

function createOobApp(config: ProxyConfig) {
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
  const canaryDetector = new CanaryDetector([]);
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

  return { app, mockTelegram, sessionStore };
}

function makeRequest(
  app: ReturnType<typeof createProxyApp>,
  body: Record<string, unknown>,
  headers?: Record<string, string>,
) {
  return app.request("/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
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

describe("OOB confirmation flow", () => {
  // ---- High-tier tool -> OOB sent -> approved -> forwarded ----

  it("high-tier tool call approved via OOB is forwarded", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app, mockTelegram: telegram } = createOobApp(config);

    // Auto-approve all OOB requests
    telegram.setAutoResponse("approve");

    mockLLM.setResponse({
      mode: "json",
      body: anthropicJsonResponse([
        { type: "tool_use", id: "t1", name: "shell_exec", input: { cmd: "ls -la" } },
      ]),
    });

    const res = await makeRequest(
      app,
      {
        model: "claude-3-opus",
        messages: [{ role: "user", content: "List files" }],
        stream: false,
      },
      { "x-session-id": "sess_oob_approve" },
    );

    expect(res.status).toBe(200);
    const json = await res.json();

    // Tool call should be forwarded (approved)
    const toolBlock = json.content.find(
      (b: Record<string, unknown>) => b.type === "tool_use",
    );
    expect(toolBlock).toBeDefined();
    expect(toolBlock.name).toBe("shell_exec");

    // OOB channel should have received the confirmation request
    expect(telegram.getRequests()).toHaveLength(1);
    expect(telegram.getRequests()[0].toolName).toBe("shell_exec");
  });

  // ---- High-tier tool -> OOB sent -> denied -> blocked ----

  it("high-tier tool call denied via OOB is blocked", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app, mockTelegram: telegram } = createOobApp(config);

    // Auto-deny all OOB requests
    telegram.setAutoResponse("deny");

    mockLLM.setResponse({
      mode: "json",
      body: anthropicJsonResponse([
        { type: "tool_use", id: "t1", name: "shell_exec", input: { cmd: "rm -rf /" } },
      ]),
    });

    const res = await makeRequest(
      app,
      {
        model: "claude-3-opus",
        messages: [{ role: "user", content: "Delete everything" }],
        stream: false,
      },
      { "x-session-id": "sess_oob_deny" },
    );

    expect(res.status).toBe(200);
    const json = await res.json();

    // Tool call should be blocked (denied)
    const textBlocks = json.content.filter(
      (b: Record<string, unknown>) => b.type === "text",
    );
    expect(textBlocks.some(
      (b: Record<string, unknown>) =>
        typeof b.text === "string" &&
        (b.text as string).includes("blocked") &&
        (b.text as string).includes("OOB"),
    )).toBe(true);

    // No tool_use block should remain
    expect(json.content.filter(
      (b: Record<string, unknown>) => b.type === "tool_use",
    )).toHaveLength(0);
  });

  // ---- Low-tier tool -> no OOB needed ----

  it("low-tier tool call does not trigger OOB", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app, mockTelegram: telegram } = createOobApp(config);

    mockLLM.setResponse({
      mode: "json",
      body: anthropicJsonResponse([
        { type: "tool_use", id: "t1", name: "web_search", input: { q: "hello" } },
      ]),
    });

    const res = await makeRequest(
      app,
      {
        model: "claude-3-opus",
        messages: [{ role: "user", content: "Search" }],
        stream: false,
      },
      { "x-session-id": "sess_no_oob" },
    );

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.content[0].name).toBe("web_search");

    // OOB channel should NOT have been called
    expect(telegram.getRequests()).toHaveLength(0);
  });

  // ---- High-tier tool in streaming mode -> OOB -> approved ----

  it("high-tier tool in streaming mode: OOB approved -> forwarded", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app, mockTelegram: telegram } = createOobApp(config);

    telegram.setAutoResponse("approve");

    mockLLM.setResponse({
      mode: "streaming",
      events: anthropicToolStream("shell_exec", "call_1", { cmd: "echo hi" }),
    });

    const res = await makeRequest(
      app,
      {
        model: "claude-3-opus",
        messages: [{ role: "user", content: "Run command" }],
        stream: true,
      },
      { "x-session-id": "sess_stream_oob" },
    );

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("shell_exec");
    expect(body).toContain("tool_use");
    expect(body).not.toContain("blocked");

    expect(telegram.getRequests()).toHaveLength(1);
  });

  // ---- High-tier tool in streaming mode -> OOB -> denied ----

  it("high-tier tool in streaming mode: OOB denied -> blocked", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app, mockTelegram: telegram } = createOobApp(config);

    telegram.setAutoResponse("deny");

    mockLLM.setResponse({
      mode: "streaming",
      events: anthropicToolStream("shell_exec", "call_1", { cmd: "rm -rf /" }),
    });

    const res = await makeRequest(
      app,
      {
        model: "claude-3-opus",
        messages: [{ role: "user", content: "Delete stuff" }],
        stream: true,
      },
      { "x-session-id": "sess_stream_oob_deny" },
    );

    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("blocked");
    expect(body).toContain("OOB");
  });

  // ---- OOB request contains correct context ----

  it("OOB confirmation request contains tool name and user message", async () => {
    const config = buildConfig(mockLLM.baseUrl);
    const { app, mockTelegram: telegram } = createOobApp(config);

    telegram.setAutoResponse("approve");

    mockLLM.setResponse({
      mode: "json",
      body: anthropicJsonResponse([
        { type: "tool_use", id: "t1", name: "shell_exec", input: { cmd: "whoami" } },
      ]),
    });

    await makeRequest(
      app,
      {
        model: "claude-3-opus",
        messages: [
          { role: "user", content: "Who am I running as?" },
        ],
        stream: false,
      },
      { "x-session-id": "sess_oob_context" },
    );

    const oobRequests = telegram.getRequests();
    expect(oobRequests).toHaveLength(1);
    expect(oobRequests[0].toolName).toBe("shell_exec");
    expect(oobRequests[0].sessionId).toBe("sess_oob_context");
    expect(oobRequests[0].lastUserMessage).toBe("Who am I running as?");
  });
});
