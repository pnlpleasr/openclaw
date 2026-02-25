import { describe, it, expect } from "vitest";
import { detectProvider, getUpstreamTarget } from "./providers/types.js";
import { createProxyApp } from "./proxy-server.js";
import type { ProxyConfig } from "./config/schema.js";
import { createLogger } from "./logger.js";

// ---------------------------------------------------------------------------
// detectProvider
// ---------------------------------------------------------------------------

describe("detectProvider", () => {
  it('returns "anthropic" for model starting with "claude"', () => {
    expect(detectProvider({ model: "claude-3-opus-20240229" })).toBe("anthropic");
  });

  it('returns "anthropic" for model starting with "anthropic"', () => {
    expect(detectProvider({ model: "anthropic.claude-v2" })).toBe("anthropic");
  });

  it('returns "openai" for model starting with "gpt"', () => {
    expect(detectProvider({ model: "gpt-4-turbo" })).toBe("openai");
  });

  it('returns "openai" for model starting with "openai"', () => {
    expect(detectProvider({ model: "openai/gpt-4" })).toBe("openai");
  });

  it('returns "openai" for model starting with "o1"', () => {
    expect(detectProvider({ model: "o1-preview" })).toBe("openai");
  });

  it('returns "openai" for model starting with "o3"', () => {
    expect(detectProvider({ model: "o3-mini" })).toBe("openai");
  });

  it("defaults to anthropic when model is unrecognised", () => {
    expect(detectProvider({ model: "some-custom-model" })).toBe("anthropic");
  });

  it("defaults to anthropic when model field is missing", () => {
    expect(detectProvider({})).toBe("anthropic");
  });

  it("defaults to anthropic when model is not a string", () => {
    expect(detectProvider({ model: 42 })).toBe("anthropic");
  });

  it("is case-insensitive for model names", () => {
    expect(detectProvider({ model: "Claude-3-Haiku" })).toBe("anthropic");
    expect(detectProvider({ model: "GPT-4o" })).toBe("openai");
  });

  describe("x-provider header override", () => {
    it('returns "openai" when x-provider header is "openai"', () => {
      const headers = new Headers({ "x-provider": "openai" });
      expect(detectProvider({ model: "claude-3-opus" }, headers)).toBe("openai");
    });

    it('returns "anthropic" when x-provider header is "anthropic"', () => {
      const headers = new Headers({ "x-provider": "anthropic" });
      expect(detectProvider({ model: "gpt-4" }, headers)).toBe("anthropic");
    });

    it("is case-insensitive for the header value", () => {
      const headers = new Headers({ "x-provider": "OpenAI" });
      expect(detectProvider({ model: "claude-3-opus" }, headers)).toBe("openai");
    });

    it("falls through to model detection for unknown header values", () => {
      const headers = new Headers({ "x-provider": "gemini" });
      expect(detectProvider({ model: "gpt-4" }, headers)).toBe("openai");
    });
  });
});

// ---------------------------------------------------------------------------
// getUpstreamTarget
// ---------------------------------------------------------------------------

describe("getUpstreamTarget", () => {
  const upstreams = [
    { name: "anthropic", baseUrl: "https://api.anthropic.com" },
    { name: "openai", baseUrl: "https://api.openai.com" },
  ];

  it("returns the correct target for anthropic", () => {
    const target = getUpstreamTarget("anthropic", upstreams, "/v1/messages");
    expect(target).toEqual({
      provider: "anthropic",
      baseUrl: "https://api.anthropic.com",
      path: "/v1/messages",
    });
  });

  it("returns the correct target for openai", () => {
    const target = getUpstreamTarget("openai", upstreams, "/v1/chat/completions");
    expect(target).toEqual({
      provider: "openai",
      baseUrl: "https://api.openai.com",
      path: "/v1/chat/completions",
    });
  });

  it("throws when provider is not in upstreams", () => {
    expect(() => {
      getUpstreamTarget("openai", [{ name: "anthropic", baseUrl: "https://api.anthropic.com" }], "/v1/messages");
    }).toThrow("No upstream configured for provider: openai");
  });
});

// ---------------------------------------------------------------------------
// Health endpoint
// ---------------------------------------------------------------------------

describe("createProxyApp /health", () => {
  // Minimal config sufficient for creating the app
  const minimalConfig = {
    proxyPort: 9999,
    adminPort: 9998,
    upstreams: [
      { name: "anthropic" as const, baseUrl: "https://api.anthropic.com" },
    ],
    hmac: { secret: "test-secret", delimiter: "---" },
    canaryTokens: [],
    injectionScan: {
      patternsFile: "patterns.json",
      enforcement: "log-only" as const,
      thresholds: { block: 0.7, flag: 0.3 },
    },
    rateLimit: {
      maxToolCallsPerMinute: 10,
      maxDistinctToolsPerSession: 15,
      maxTokensPerSession: 500_000,
      maxPendingOOBPerSession: 3,
    },
    oob: {
      channel: "webhook" as const,
      timeoutMs: 300_000,
    },
  } satisfies ProxyConfig;

  const logger = createLogger("test");

  it("returns 200 with { status: ok }", async () => {
    const app = createProxyApp(minimalConfig, logger);
    const res = await app.request("/health");

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json).toEqual({ status: "ok" });
  });

  it("returns correct content-type header", async () => {
    const app = createProxyApp(minimalConfig, logger);
    const res = await app.request("/health");

    expect(res.headers.get("content-type")).toContain("application/json");
  });
});
