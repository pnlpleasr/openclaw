import { describe, it, expect } from "vitest";
import {
  ProxyConfigSchema,
  UpstreamConfigSchema,
  HmacConfigSchema,
  InjectionScanConfigSchema,
  ToolEntrySchema,
  ToolAllowlistConfigSchema,
  RateLimitConfigSchema,
  OobConfigSchema,
  InjectionPatternSchema,
} from "./schema.js";
import {
  DEFAULT_PROXY_PORT,
  DEFAULT_ADMIN_PORT,
  DEFAULT_HMAC_DELIMITER,
  DEFAULT_INJECTION_ENFORCEMENT,
  DEFAULT_INJECTION_BLOCK_THRESHOLD,
  DEFAULT_INJECTION_FLAG_THRESHOLD,
  DEFAULT_MAX_TOOL_CALLS_PER_MINUTE,
  DEFAULT_MAX_DISTINCT_TOOLS_PER_SESSION,
  DEFAULT_MAX_TOKENS_PER_SESSION,
  DEFAULT_MAX_PENDING_OOB_PER_SESSION,
  DEFAULT_OOB_TIMEOUT_MS,
} from "./defaults.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** A fully-specified valid config (no defaults needed). */
function fullConfig() {
  return {
    proxyPort: 8080,
    adminPort: 8081,
    upstreams: [
      { name: "anthropic" as const, baseUrl: "https://api.anthropic.com" },
      { name: "openai" as const, baseUrl: "https://api.openai.com" },
    ],
    hmac: {
      secret: "my-secret",
      delimiter: "---SPLIT---",
      registeredHashes: ["hash1", "hash2"],
    },
    canaryTokens: ["canary-abc-123"],
    injectionScan: {
      patternsFile: "patterns.json",
      enforcement: "enforce" as const,
      thresholds: { block: 0.8, flag: 0.4 },
    },
    rateLimit: {
      maxToolCallsPerMinute: 20,
      maxDistinctToolsPerSession: 30,
      maxTokensPerSession: 1_000_000,
      maxPendingOOBPerSession: 5,
    },
    oob: {
      channel: "telegram" as const,
      telegramBotToken: "bot-token",
      telegramChatId: "chat-id",
      timeoutMs: 120_000,
    },
  };
}

/** The minimal config that should still pass after defaults are applied. */
function minimalConfig() {
  return {
    upstreams: [
      { name: "anthropic" as const, baseUrl: "https://api.anthropic.com" },
    ],
    hmac: { secret: "" },
    injectionScan: { patternsFile: "patterns.json" },
    oob: { channel: "webhook" as const },
  };
}

// ---------------------------------------------------------------------------
// ProxyConfigSchema -- full config
// ---------------------------------------------------------------------------

describe("ProxyConfigSchema", () => {
  it("parses a fully-specified valid config", () => {
    const result = ProxyConfigSchema.parse(fullConfig());

    expect(result.proxyPort).toBe(8080);
    expect(result.adminPort).toBe(8081);
    expect(result.upstreams).toHaveLength(2);
    expect(result.hmac.secret).toBe("my-secret");
    expect(result.hmac.delimiter).toBe("---SPLIT---");
    expect(result.canaryTokens).toEqual(["canary-abc-123"]);
    expect(result.injectionScan.enforcement).toBe("enforce");
    expect(result.injectionScan.thresholds.block).toBe(0.8);
    expect(result.rateLimit.maxToolCallsPerMinute).toBe(20);
    expect(result.oob.channel).toBe("telegram");
    expect(result.oob.telegramBotToken).toBe("bot-token");
    expect(result.oob.timeoutMs).toBe(120_000);
  });

  it("fills in defaults for a minimal config", () => {
    const result = ProxyConfigSchema.parse(minimalConfig());

    expect(result.proxyPort).toBe(DEFAULT_PROXY_PORT);
    expect(result.adminPort).toBe(DEFAULT_ADMIN_PORT);
    expect(result.hmac.delimiter).toBe(DEFAULT_HMAC_DELIMITER);
    expect(result.canaryTokens).toEqual([]);
    expect(result.injectionScan.enforcement).toBe(
      DEFAULT_INJECTION_ENFORCEMENT,
    );
    expect(result.injectionScan.thresholds.block).toBe(
      DEFAULT_INJECTION_BLOCK_THRESHOLD,
    );
    expect(result.injectionScan.thresholds.flag).toBe(
      DEFAULT_INJECTION_FLAG_THRESHOLD,
    );
    expect(result.rateLimit.maxToolCallsPerMinute).toBe(
      DEFAULT_MAX_TOOL_CALLS_PER_MINUTE,
    );
    expect(result.rateLimit.maxDistinctToolsPerSession).toBe(
      DEFAULT_MAX_DISTINCT_TOOLS_PER_SESSION,
    );
    expect(result.rateLimit.maxTokensPerSession).toBe(
      DEFAULT_MAX_TOKENS_PER_SESSION,
    );
    expect(result.rateLimit.maxPendingOOBPerSession).toBe(
      DEFAULT_MAX_PENDING_OOB_PER_SESSION,
    );
    expect(result.oob.timeoutMs).toBe(DEFAULT_OOB_TIMEOUT_MS);
  });

  it("rejects when proxyPort is not a number", () => {
    const cfg = { ...minimalConfig(), proxyPort: "not-a-number" };
    expect(() => ProxyConfigSchema.parse(cfg)).toThrow();
  });

  it("rejects when upstreams is empty", () => {
    const cfg = { ...minimalConfig(), upstreams: [] };
    expect(() => ProxyConfigSchema.parse(cfg)).toThrow();
  });
});

// ---------------------------------------------------------------------------
// UpstreamConfigSchema
// ---------------------------------------------------------------------------

describe("UpstreamConfigSchema", () => {
  it("rejects upstream with missing baseUrl", () => {
    expect(() =>
      UpstreamConfigSchema.parse({ name: "anthropic" }),
    ).toThrow();
  });

  it("rejects upstream with invalid baseUrl (not a URL)", () => {
    expect(() =>
      UpstreamConfigSchema.parse({ name: "anthropic", baseUrl: "not-a-url" }),
    ).toThrow();
  });

  it("rejects upstream with unknown provider name", () => {
    expect(() =>
      UpstreamConfigSchema.parse({
        name: "google",
        baseUrl: "https://api.google.com",
      }),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// ToolEntrySchema / ToolAllowlistConfigSchema
// ---------------------------------------------------------------------------

describe("ToolEntrySchema", () => {
  it("rejects an invalid tier value", () => {
    expect(() =>
      ToolEntrySchema.parse({ tier: "extreme", argPatterns: {} }),
    ).toThrow();
  });

  it("defaults argPatterns to empty object", () => {
    const result = ToolEntrySchema.parse({ tier: "low" });
    expect(result.argPatterns).toEqual({});
  });
});

describe("ToolAllowlistConfigSchema", () => {
  it("parses a valid allowlist", () => {
    const result = ToolAllowlistConfigSchema.parse({
      tools: {
        web_search: { tier: "low", argPatterns: {} },
        shell_exec: { tier: "high", argPatterns: { command: ".*" } },
      },
    });
    expect(result.tools.web_search.tier).toBe("low");
    expect(result.tools.shell_exec.argPatterns.command).toBe(".*");
  });
});

// ---------------------------------------------------------------------------
// InjectionScanConfigSchema
// ---------------------------------------------------------------------------

describe("InjectionScanConfigSchema", () => {
  it("rejects an invalid enforcement mode", () => {
    expect(() =>
      InjectionScanConfigSchema.parse({
        patternsFile: "p.json",
        enforcement: "yolo",
      }),
    ).toThrow();
  });

  it("defaults enforcement to log-only", () => {
    const result = InjectionScanConfigSchema.parse({
      patternsFile: "p.json",
    });
    expect(result.enforcement).toBe("log-only");
  });

  it("rejects block threshold > 1", () => {
    expect(() =>
      InjectionScanConfigSchema.parse({
        patternsFile: "p.json",
        thresholds: { block: 1.5, flag: 0.3 },
      }),
    ).toThrow();
  });

  it("rejects flag threshold < 0", () => {
    expect(() =>
      InjectionScanConfigSchema.parse({
        patternsFile: "p.json",
        thresholds: { block: 0.7, flag: -0.1 },
      }),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// HmacConfigSchema
// ---------------------------------------------------------------------------

describe("HmacConfigSchema", () => {
  it("defaults delimiter", () => {
    const result = HmacConfigSchema.parse({ secret: "s" });
    expect(result.delimiter).toBe(DEFAULT_HMAC_DELIMITER);
  });

  it("allows registeredHashes to be omitted", () => {
    const result = HmacConfigSchema.parse({ secret: "s" });
    expect(result.registeredHashes).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// RateLimitConfigSchema
// ---------------------------------------------------------------------------

describe("RateLimitConfigSchema", () => {
  it("fills in all defaults from empty object", () => {
    const result = RateLimitConfigSchema.parse({});
    expect(result.maxToolCallsPerMinute).toBe(DEFAULT_MAX_TOOL_CALLS_PER_MINUTE);
    expect(result.maxDistinctToolsPerSession).toBe(
      DEFAULT_MAX_DISTINCT_TOOLS_PER_SESSION,
    );
    expect(result.maxTokensPerSession).toBe(DEFAULT_MAX_TOKENS_PER_SESSION);
    expect(result.maxPendingOOBPerSession).toBe(
      DEFAULT_MAX_PENDING_OOB_PER_SESSION,
    );
  });

  it("rejects non-integer values", () => {
    expect(() =>
      RateLimitConfigSchema.parse({ maxToolCallsPerMinute: 10.5 }),
    ).toThrow();
  });

  it("rejects negative values", () => {
    expect(() =>
      RateLimitConfigSchema.parse({ maxToolCallsPerMinute: -1 }),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// OobConfigSchema
// ---------------------------------------------------------------------------

describe("OobConfigSchema", () => {
  it("rejects unknown channel", () => {
    expect(() => OobConfigSchema.parse({ channel: "slack" })).toThrow();
  });

  it("defaults timeoutMs", () => {
    const result = OobConfigSchema.parse({ channel: "webhook" });
    expect(result.timeoutMs).toBe(DEFAULT_OOB_TIMEOUT_MS);
  });

  it("allows optional telegram fields", () => {
    const result = OobConfigSchema.parse({ channel: "telegram" });
    expect(result.telegramBotToken).toBeUndefined();
    expect(result.telegramChatId).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// InjectionPatternSchema
// ---------------------------------------------------------------------------

describe("InjectionPatternSchema", () => {
  it("parses a valid pattern", () => {
    const result = InjectionPatternSchema.parse({
      id: "rs-001",
      regex: "ignore\\s+previous",
      severity: 0.9,
      category: "role_spoofing",
    });
    expect(result.flags).toBe("i"); // default
    expect(result.id).toBe("rs-001");
  });

  it("rejects severity > 1", () => {
    expect(() =>
      InjectionPatternSchema.parse({
        id: "x",
        regex: "x",
        severity: 1.1,
        category: "role_spoofing",
      }),
    ).toThrow();
  });

  it("rejects unknown category", () => {
    expect(() =>
      InjectionPatternSchema.parse({
        id: "x",
        regex: "x",
        severity: 0.5,
        category: "unknown_cat",
      }),
    ).toThrow();
  });
});
