# Security Proxy Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a transparent reverse proxy sidecar at `packages/security-proxy` that intercepts all LLM API calls from OpenClaw, applies prompt injection defenses, validates tool calls, and gates high-risk actions behind Telegram OOB confirmation.

**Architecture:** Hono-based HTTP proxy on `127.0.0.1:9999` with SSE streaming. Pre-request pipeline (HMAC, injection scan, sanitize) runs before forwarding to LLM. Post-response pipeline (tool allowlist, canary detection, rate limiting, OOB confirm) runs on buffered tool calls. Admin API on port 9998.

**Tech Stack:** TypeScript (ESM), Hono, Zod, Grammy, Vitest, Node.js 22+

**Design doc:** `docs/plans/2026-02-24-security-proxy-design.md`

---

## Phase 1: Foundation (Tasks 1-4)

### Task 1: Package Scaffolding

**Files:**
- Create: `packages/security-proxy/package.json`
- Create: `packages/security-proxy/tsconfig.json`
- Create: `packages/security-proxy/src/index.ts`

**Step 1: Create package.json**

```json
{
  "name": "@openclaw/security-proxy",
  "version": "0.1.0",
  "description": "LLM provider security proxy sidecar for OpenClaw",
  "type": "module",
  "main": "dist/index.js",
  "exports": {
    ".": "./dist/index.js"
  },
  "scripts": {
    "dev": "tsx watch src/index.ts",
    "build": "tsdown src/index.ts --format esm --target node22",
    "test": "vitest run",
    "test:watch": "vitest watch"
  },
  "dependencies": {
    "hono": "^4.11.10",
    "@hono/node-server": "^1.14.1",
    "zod": "^4.3.6",
    "grammy": "^1.40.0",
    "yaml": "^2.7.1"
  },
  "devDependencies": {
    "tsx": "^4.19.0",
    "tsdown": "^0.12.5",
    "vitest": "^3.2.1",
    "@types/node": "^22.15.0"
  },
  "engines": {
    "node": ">=22.12.0"
  }
}
```

**Step 2: Create tsconfig.json**

```json
{
  "extends": "../../tsconfig.json",
  "compilerOptions": {
    "rootDir": "src",
    "outDir": "dist"
  },
  "include": ["src/**/*"]
}
```

**Step 3: Create minimal entry point**

`packages/security-proxy/src/index.ts`:
```typescript
console.log("@openclaw/security-proxy starting...");
```

**Step 4: Install dependencies**

Run: `pnpm install`
Expected: Success, lockfile updated

**Step 5: Verify the package is recognized**

Run: `pnpm --filter @openclaw/security-proxy exec -- node -e "console.log('ok')"`
Expected: `ok`

**Step 6: Commit**

```
feat(security-proxy): scaffold package structure

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 2: Config Schema and Loader

**Files:**
- Create: `packages/security-proxy/src/config/schema.ts`
- Create: `packages/security-proxy/src/config/loader.ts`
- Create: `packages/security-proxy/src/config/defaults.ts`
- Create: `packages/security-proxy/config/proxy-config.yaml`
- Create: `packages/security-proxy/config/patterns.json`
- Create: `packages/security-proxy/config/tools-allowlist.json`
- Test: `packages/security-proxy/src/config/schema.test.ts`
- Test: `packages/security-proxy/src/config/loader.test.ts`

**Step 1: Write the config Zod schema**

`packages/security-proxy/src/config/schema.ts`:

Define Zod schemas for:
- `ProxyConfig` (top-level): upstream endpoints, proxy port, admin port, hmac secret, canary tokens, enforcement mode, OOB settings
- `UpstreamConfig`: baseUrl, name (anthropic/openai)
- `HmacConfig`: secret, delimiter, registered hashes
- `InjectionScanConfig`: patternsFile path, enforcement mode (enforce/log-only), thresholds
- `ToolAllowlistConfig`: tools map with tier + argPatterns
- `RateLimitConfig`: maxToolCallsPerMinute, maxDistinctToolsPerSession, maxTokensPerSession, maxPendingOOBPerSession
- `OobConfig`: channel (telegram/webhook), telegram bot token, telegram chat ID, timeout
- `TierConfig`: enum LOW/MEDIUM/HIGH

**Step 2: Write tests for schema validation**

Test valid configs parse, invalid configs reject with clear errors, defaults are applied for optional fields.

**Step 3: Run tests to verify they fail**

Run: `pnpm --filter @openclaw/security-proxy test -- src/config/schema.test.ts`
Expected: FAIL (schema.ts not implemented yet or partial)

**Step 4: Implement schema**

Write the full Zod schemas.

**Step 5: Run tests to verify they pass**

Expected: PASS

**Step 6: Write the config loader with hot-reload**

`packages/security-proxy/src/config/loader.ts`:

- `loadConfig(configDir: string): ProxyConfig` -- reads `proxy-config.yaml`, `patterns.json`, `tools-allowlist.json`, validates with Zod
- `watchConfig(configDir: string, onChange: (config: ProxyConfig) => void)` -- uses `fs.watch` on the config directory, debounces (500ms), reloads + validates on change
- On validation error during hot-reload: log warning, keep previous valid config

**Step 7: Write loader tests**

Test loading from fixture files, hot-reload detection (write to temp file, assert callback fires), invalid file handling.

**Step 8: Run tests**

Expected: PASS

**Step 9: Write default config files**

Create `config/proxy-config.yaml`, `config/patterns.json`, `config/tools-allowlist.json` with sensible defaults from the design doc.

**Step 10: Write defaults.ts**

Export default values used by the Zod schemas.

**Step 11: Commit**

```
feat(security-proxy): add config schema, loader, and hot-reload

Zod-validated YAML config with fs.watch hot-reload. Includes default
patterns.json and tools-allowlist.json.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 3: Structured Logger

**Files:**
- Create: `packages/security-proxy/src/logger.ts`
- Test: `packages/security-proxy/src/logger.test.ts`

**Step 1: Write logger tests**

Test that:
- `createLogger("proxy")` returns a logger with standard methods
- `logger.security(event)` outputs structured JSON with required fields (timestamp, sessionId, eventType, level: "security")
- Sensitive fields (Authorization, x-api-key) are redacted in metadata

**Step 2: Run tests, verify fail**

**Step 3: Implement logger**

`packages/security-proxy/src/logger.ts`:

```typescript
import { Logger } from "tslog";

export type SecurityEvent = {
  eventType: string;
  sessionId?: string;
  matchedRule?: string;
  requestContext?: Record<string, unknown>;
};

export function createLogger(name: string) {
  const base = new Logger({ name, type: "json" });

  return {
    debug: (msg: string, meta?: Record<string, unknown>) => base.debug(msg, redact(meta)),
    info: (msg: string, meta?: Record<string, unknown>) => base.info(msg, redact(meta)),
    warn: (msg: string, meta?: Record<string, unknown>) => base.warn(msg, redact(meta)),
    error: (msg: string, meta?: Record<string, unknown>) => base.error(msg, redact(meta)),
    security: (event: SecurityEvent) => base.warn("[SECURITY]", redact(event)),
  };
}

function redact(obj?: Record<string, unknown>): Record<string, unknown> | undefined {
  // Deep-clone and replace Authorization, x-api-key, apiKey values with "[REDACTED]"
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): add structured JSON logger with security events

Custom "security" log level, automatic redaction of API keys and auth
headers in all log output.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 4: Basic Proxy Server (Transparent Passthrough)

**Files:**
- Create: `packages/security-proxy/src/proxy-server.ts`
- Create: `packages/security-proxy/src/providers/types.ts`
- Create: `packages/security-proxy/src/providers/anthropic.ts`
- Create: `packages/security-proxy/src/providers/openai.ts`
- Modify: `packages/security-proxy/src/index.ts`
- Test: `packages/security-proxy/src/proxy-server.test.ts`

**Step 1: Define provider types**

`packages/security-proxy/src/providers/types.ts`:
```typescript
export type Provider = "anthropic" | "openai";

export type UpstreamTarget = {
  provider: Provider;
  baseUrl: string;
  path: string;
};

export function detectProvider(request: Request): Provider {
  // Check model field in body or x-provider header
}

export function getUpstreamTarget(provider: Provider, config: ProxyConfig, path: string): UpstreamTarget {
  // Map provider to upstream URL
}
```

**Step 2: Write integration test with mock upstream**

Create a test that:
1. Starts a mock LLM server that echoes requests
2. Starts the proxy pointing at the mock
3. Sends a request to the proxy
4. Asserts the mock received the forwarded request
5. Asserts the proxy returned the mock's response

**Step 3: Run test, verify fail**

**Step 4: Implement proxy server**

`packages/security-proxy/src/proxy-server.ts`:

```typescript
import { Hono } from "hono";
import { serve } from "@hono/node-server";

export function createProxyApp(config: ProxyConfig) {
  const app = new Hono();

  // Health check
  app.get("/health", (c) => c.json({ status: "ok" }));

  // Catch-all: forward to upstream
  app.all("/*", async (c) => {
    const provider = detectProvider(c.req);
    const target = getUpstreamTarget(provider, config, c.req.path);

    // Forward request
    const upstream = await fetch(`${target.baseUrl}${target.path}`, {
      method: c.req.method,
      headers: forwardHeaders(c.req.raw.headers, config),
      body: c.req.raw.body,
    });

    // Forward response (including streaming)
    return new Response(upstream.body, {
      status: upstream.status,
      headers: upstream.headers,
    });
  });

  return app;
}
```

**Step 5: Update index.ts to start the server**

```typescript
import { serve } from "@hono/node-server";
import { createProxyApp } from "./proxy-server.js";
import { loadConfig } from "./config/loader.js";

const config = loadConfig("./config");
const app = createProxyApp(config);

serve({ fetch: app.fetch, hostname: "127.0.0.1", port: config.proxyPort ?? 9999 });
```

**Step 6: Run test, verify pass**

**Step 7: Manual smoke test**

Run: `pnpm --filter @openclaw/security-proxy dev`
Run: `curl -s http://127.0.0.1:9999/health`
Expected: `{"status":"ok"}`

**Step 8: Commit**

```
feat(security-proxy): add transparent reverse proxy with provider detection

Forwards requests to Anthropic or OpenAI based on model field.
Supports streaming passthrough. No security checks yet.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

## Phase 2: Streaming Engine (Tasks 5-7)

### Task 5: SSE Parser

**Files:**
- Create: `packages/security-proxy/src/streaming/sse-parser.ts`
- Test: `packages/security-proxy/src/streaming/sse-parser.test.ts`

**Step 1: Write SSE parser tests**

Test parsing of:
- Standard SSE events (`event: message_start\ndata: {...}\n\n`)
- Multi-line data fields
- Events with and without event type
- `[DONE]` sentinel
- Partial/incomplete events (chunk boundaries mid-event)
- Keep-alive comments (`: keepalive`)

**Step 2: Run tests, verify fail**

**Step 3: Implement SSE parser**

`packages/security-proxy/src/streaming/sse-parser.ts`:

A `TransformStream`-based parser that:
- Takes a `ReadableStream<Uint8Array>` (raw HTTP response body)
- Outputs `SSEEvent` objects: `{ event?: string; data: string; id?: string }`
- Handles chunk boundaries correctly (events can span multiple chunks)
- Emits a special `{ event: "done" }` for `[DONE]`

```typescript
export type SSEEvent = {
  event?: string;
  data: string;
  id?: string;
  raw: string; // Original text for faithful forwarding
};

export function createSSEParser(): TransformStream<string, SSEEvent> {
  // Line-based parser with buffer for incomplete lines
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): add SSE event stream parser

TransformStream-based parser that handles chunk boundaries, multi-line
data, and [DONE] sentinels.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 6: Provider Normalizers

**Files:**
- Create: `packages/security-proxy/src/providers/anthropic.ts`
- Create: `packages/security-proxy/src/providers/openai.ts`
- Modify: `packages/security-proxy/src/providers/types.ts`
- Test: `packages/security-proxy/src/providers/anthropic.test.ts`
- Test: `packages/security-proxy/src/providers/openai.test.ts`

**Step 1: Define NormalizedToolCall type**

Add to `types.ts`:
```typescript
export type NormalizedToolCall = {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
  rawEvents: SSEEvent[];
};

export type NormalizedRequest = {
  provider: Provider;
  systemPrompt: string | undefined;
  userMessages: Array<{ role: string; content: string }>;
  model: string;
  stream: boolean;
  raw: unknown; // Original request body
};
```

**Step 2: Write Anthropic normalizer tests**

Test:
- Extract system prompt from `system` field (Anthropic format)
- Extract user messages from `messages` array
- Parse streaming `content_block_start`/`content_block_delta`/`content_block_stop` for tool_use into `NormalizedToolCall`
- Parse non-streaming `tool_use` content blocks into `NormalizedToolCall`
- Handle text-only responses (no tool calls)

Use fixture data from real Anthropic API responses (sanitized).

**Step 3: Run tests, verify fail**

**Step 4: Implement Anthropic normalizer**

`packages/security-proxy/src/providers/anthropic.ts`:

```typescript
export function normalizeAnthropicRequest(body: unknown): NormalizedRequest { ... }
export function extractToolCallsFromAnthropicStream(events: SSEEvent[]): NormalizedToolCall[] { ... }
export function extractToolCallsFromAnthropicResponse(body: unknown): NormalizedToolCall[] { ... }
```

**Step 5: Run tests, verify pass**

**Step 6: Write OpenAI normalizer tests and implement**

Same pattern but for OpenAI format:
- System prompt from first message with `role: "system"`
- Tool calls from `tool_calls` array in assistant messages
- Streaming: `function` field in delta objects

**Step 7: Run all tests, verify pass**

**Step 8: Commit**

```
feat(security-proxy): add Anthropic and OpenAI provider normalizers

Normalize both request formats to common NormalizedRequest and
NormalizedToolCall types for provider-agnostic security checks.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 7: Stream Transformer (State Machine)

**Files:**
- Create: `packages/security-proxy/src/streaming/tool-buffer.ts`
- Create: `packages/security-proxy/src/streaming/stream-transformer.ts`
- Test: `packages/security-proxy/src/streaming/tool-buffer.test.ts`
- Test: `packages/security-proxy/src/streaming/stream-transformer.test.ts`

**Step 1: Write tool buffer tests**

Test:
- Buffering `content_block_start` (tool_use) through `content_block_stop`
- Assembling partial JSON from `content_block_delta` events
- Emitting a complete `NormalizedToolCall` on `content_block_stop`
- Handling malformed JSON gracefully
- Multiple tool calls in sequence

**Step 2: Run tests, verify fail**

**Step 3: Implement tool buffer**

`packages/security-proxy/src/streaming/tool-buffer.ts`:

```typescript
export type BufferState = "idle" | "buffering";

export class ToolBuffer {
  private state: BufferState = "idle";
  private currentBlockIndex: number = -1;
  private bufferedEvents: SSEEvent[] = [];
  private jsonAccumulator: string = "";

  onEvent(event: SSEEvent): {
    action: "forward" | "buffer" | "complete";
    toolCall?: NormalizedToolCall;
  } {
    // Parse event data, determine if tool_use block
    // If text block: return { action: "forward" }
    // If tool_use start: transition to buffering
    // If delta while buffering: accumulate
    // If stop while buffering: assemble and return { action: "complete", toolCall }
  }
}
```

**Step 4: Run tests, verify pass**

**Step 5: Write stream transformer tests**

Test the full state machine:
- Text-only stream: all events forwarded immediately
- Stream with one low-tier tool call: events buffered, validated, forwarded
- Stream with blocked tool call: events buffered, blocked, synthetic text injected
- Stream with high-tier tool call: enters PENDING_OOB state
- Multiple tool calls: each tracked independently
- Error state: well-formed rejection synthesized
- Keep-alive emission during PENDING_OOB

**Step 6: Run tests, verify fail**

**Step 7: Implement stream transformer**

`packages/security-proxy/src/streaming/stream-transformer.ts`:

```typescript
export type ToolCallValidator = (toolCall: NormalizedToolCall) => Promise<
  | { action: "approve" }
  | { action: "block"; reason: string }
  | { action: "oob-pending"; requestId: string }
>;

export function createStreamTransformer(opts: {
  provider: Provider;
  validator: ToolCallValidator;
  onOobRequest?: (requestId: string) => void;
}): TransformStream<SSEEvent, SSEEvent> {
  // State machine implementation
  // Uses ToolBuffer internally
  // Forwards text events, buffers tool events, validates complete tool calls
}
```

The transformer is a `TransformStream<SSEEvent, SSEEvent>` -- it reads parsed SSE events and outputs (potentially modified) SSE events. Blocked tool calls become synthetic text events.

**Step 8: Run tests, verify pass**

**Step 9: Commit**

```
feat(security-proxy): add streaming state machine with tool buffering

Three-state machine (PASSTHROUGH, BUFFERING, PENDING_OOB) that forwards
text immediately and buffers tool_use blocks for validation. Per-block
state tracking for multi-tool responses.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

## Phase 3: Pre-Request Pipeline (Tasks 8-10)

### Task 8: Input Sanitization

**Files:**
- Create: `packages/security-proxy/src/pipeline/pre-request/sanitize.ts`
- Test: `packages/security-proxy/src/pipeline/pre-request/sanitize.test.ts`

**Step 1: Write sanitization tests**

Test:
- Zero-width characters stripped (U+200B, U+200C, U+200D, U+FEFF, U+200E, U+200F)
- Bidi overrides stripped (U+202A-U+202E, U+2066-U+2069)
- Unicode tag characters stripped (U+E0001-U+E007F)
- NFC normalization applied
- Normal text unchanged
- System/assistant messages NOT modified
- Returns log of what was sanitized (character, position, message index)

**Step 2: Run tests, verify fail**

**Step 3: Implement sanitizer**

```typescript
export type SanitizeResult = {
  sanitized: NormalizedRequest;
  modifications: Array<{
    messageIndex: number;
    original: string;
    sanitized: string;
    removedChars: Array<{ char: string; codepoint: string; position: number }>;
  }>;
};

export function sanitizeRequest(request: NormalizedRequest): SanitizeResult {
  // Only process user-role messages
  // Strip dangerous unicode ranges
  // Normalize to NFC
  // Return modifications log
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): add input sanitization for dangerous unicode

Strips zero-width, bidi override, and tag characters from user messages.
NFC normalization. Audit log of all modifications.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 9: HMAC System Prompt Verification

**Files:**
- Create: `packages/security-proxy/src/pipeline/pre-request/hmac-verify.ts`
- Test: `packages/security-proxy/src/pipeline/pre-request/hmac-verify.test.ts`

**Step 1: Write HMAC tests**

Test:
- Valid system prompt passes
- Tampered system prompt fails (403)
- Missing system prompt fails
- Dynamic suffix after delimiter is ignored (prefix-only HMAC)
- Multiple registered hashes: any match passes
- Re-registration via `registerHash(hash)` works
- Empty HMAC secret disables verification (for development)

**Step 2: Run tests, verify fail**

**Step 3: Implement HMAC verifier**

```typescript
import { createHmac } from "node:crypto";

export class HmacVerifier {
  private registeredHashes: Set<string>;
  private secret: string;
  private delimiter: string;

  constructor(config: HmacConfig) {
    this.secret = config.secret;
    this.delimiter = config.delimiter;
    this.registeredHashes = new Set(config.registeredHashes ?? []);
  }

  verify(systemPrompt: string | undefined): { valid: boolean; reason?: string } {
    if (!this.secret) return { valid: true }; // Disabled
    if (!systemPrompt) return { valid: false, reason: "missing system prompt" };

    const prefix = this.extractPrefix(systemPrompt);
    const hash = createHmac("sha256", this.secret).update(prefix).digest("hex");
    return this.registeredHashes.has(hash)
      ? { valid: true }
      : { valid: false, reason: "system prompt HMAC mismatch" };
  }

  registerHash(hash: string): void {
    this.registeredHashes.add(hash);
  }

  computeHash(text: string): string {
    return createHmac("sha256", this.secret).update(text).digest("hex");
  }

  private extractPrefix(prompt: string): string {
    const idx = prompt.indexOf(this.delimiter);
    return idx === -1 ? prompt : prompt.slice(0, idx);
  }
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): add HMAC system prompt verification

HMAC-SHA256 of system prompt prefix with configurable delimiter for
dynamic content. Supports multiple registered hashes.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 10: Injection Pattern Scanner

**Files:**
- Create: `packages/security-proxy/src/pipeline/pre-request/injection-scan.ts`
- Test: `packages/security-proxy/src/pipeline/pre-request/injection-scan.test.ts`

**Step 1: Write scanner tests**

Test:
- Known injection phrases detected with correct severity
- Cumulative score calculation: two 0.4 patterns -> 0.8 -> block
- Score below 0.3 -> pass silently
- Score 0.3-0.7 -> flag (log but allow)
- Score above 0.7 -> block
- Base64 blocks detected
- Unicode homoglyphs detected
- Delimiter escape attempts detected
- Normal text produces score 0.0
- Dry-run mode: would-block returns flag instead of block
- Patterns loaded from JSON file
- Scanning tool call arguments (not just messages)

**Step 2: Run tests, verify fail**

**Step 3: Implement scanner**

```typescript
export type ScanResult = {
  action: "pass" | "flag" | "block";
  score: number;
  matchedPatterns: Array<{
    id: string;
    category: string;
    severity: number;
    match: string;
  }>;
};

export class InjectionScanner {
  private patterns: Array<{
    id: string;
    regex: RegExp;
    severity: number;
    category: string;
  }>;
  private thresholds: { block: number; flag: number };
  private enforcement: "enforce" | "log-only";

  constructor(patternsConfig: InjectionScanConfig) { ... }

  scan(text: string): ScanResult {
    let score = 0;
    const matches = [];
    for (const pattern of this.patterns) {
      const match = pattern.regex.exec(text);
      if (match) {
        score += pattern.severity;
        matches.push({
          id: pattern.id,
          category: pattern.category,
          severity: pattern.severity,
          match: match[0],
        });
      }
    }
    const action =
      score >= this.thresholds.block
        ? this.enforcement === "log-only"
          ? "flag"
          : "block"
        : score >= this.thresholds.flag
          ? "flag"
          : "pass";
    return { action, score, matchedPatterns: matches };
  }

  scanRequest(request: NormalizedRequest): ScanResult {
    // Scan all user messages, combine results
  }

  scanToolArguments(toolCall: NormalizedToolCall): ScanResult {
    // Stringify arguments and scan
  }
}
```

**Step 4: Run tests, verify pass**

**Step 5: Write the default patterns.json**

Include 20+ patterns covering:
- Role spoofing (6 patterns)
- Encoding attacks (4 patterns)
- Prompt leaking (4 patterns)
- Delimiter escape (4 patterns)
- Jailbreak attempts (4 patterns)

Each with calibrated severity weights.

**Step 6: Commit**

```
feat(security-proxy): add injection pattern scanner with severity scoring

Configurable regex patterns with cumulative severity scoring. Supports
dry-run mode for threshold tuning. Scans both user messages and tool
call arguments.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

## Phase 4: Post-Response Pipeline (Tasks 11-14)

### Task 11: Tool-Call Allowlisting

**Files:**
- Create: `packages/security-proxy/src/pipeline/post-response/tool-allowlist.ts`
- Test: `packages/security-proxy/src/pipeline/post-response/tool-allowlist.test.ts`

**Step 1: Write allowlist tests**

Test:
- Allowed tool with valid args -> approve
- Allowed tool with invalid args (pattern mismatch) -> block
- Unknown tool (not in allowlist) -> block
- Tier classification: low, medium, high
- Arg pattern validation with regex
- Tool name that looks similar to allowed (e.g., "shell_exec2") -> block
- Injection detected in tool arguments -> block

**Step 2: Run tests, verify fail**

**Step 3: Implement tool allowlist**

```typescript
export type AllowlistResult = {
  action: "approve" | "block" | "oob-required";
  tier: "low" | "medium" | "high";
  reason?: string;
};

export class ToolAllowlist {
  constructor(
    private allowedTools: Record<
      string,
      { tier: string; argPatterns: Record<string, string> }
    >,
    private injectionScanner: InjectionScanner,
  ) {}

  validate(toolCall: NormalizedToolCall): AllowlistResult {
    const tool = this.allowedTools[toolCall.name];
    if (!tool) {
      return {
        action: "block",
        tier: "high",
        reason: `unknown tool: ${toolCall.name}`,
      };
    }

    // Validate argument patterns
    for (const [arg, pattern] of Object.entries(tool.argPatterns)) {
      const value = String(toolCall.arguments[arg] ?? "");
      if (!new RegExp(pattern).test(value)) {
        return {
          action: "block",
          tier: tool.tier as "low" | "medium" | "high",
          reason: `arg ${arg} failed pattern: ${pattern}`,
        };
      }
    }

    // Scan arguments for injection
    const scan = this.injectionScanner.scanToolArguments(toolCall);
    if (scan.action === "block") {
      return {
        action: "block",
        tier: tool.tier as "low" | "medium" | "high",
        reason: `injection in args: ${scan.matchedPatterns.map((p) => p.id).join(", ")}`,
      };
    }

    // Route by tier
    if (tool.tier === "high") {
      return { action: "oob-required", tier: "high" };
    }
    return { action: "approve", tier: tool.tier as "low" | "medium" };
  }
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): add tool-call allowlisting with tier system

Validates tool names, argument patterns, and scans arguments for
injection. Routes high-tier tools to OOB confirmation.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 12: Canary Token Detection

**Files:**
- Create: `packages/security-proxy/src/pipeline/post-response/canary-detect.ts`
- Test: `packages/security-proxy/src/pipeline/post-response/canary-detect.test.ts`

**Step 1: Write canary tests**

Test:
- Canary in text content -> detected
- Canary in tool call arguments -> detected
- Canary substring (partial match) -> not detected (exact match only)
- No canary present -> clean
- Multiple canaries: any one triggers detection
- Case-sensitive matching

**Step 2: Run tests, verify fail**

**Step 3: Implement canary detector**

```typescript
export class CanaryDetector {
  constructor(private canaryTokens: string[]) {}

  scan(text: string): { detected: boolean; token?: string } {
    for (const token of this.canaryTokens) {
      if (text.includes(token)) return { detected: true, token };
    }
    return { detected: false };
  }

  scanToolCall(
    toolCall: NormalizedToolCall,
  ): { detected: boolean; token?: string } {
    return this.scan(JSON.stringify(toolCall.arguments));
  }
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): add canary token detection

Scans text content and tool arguments for canary tokens. Exact string
matching, case-sensitive.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 13: Session Store and Rate Limiting

**Files:**
- Create: `packages/security-proxy/src/sessions/session-store.ts`
- Create: `packages/security-proxy/src/pipeline/post-response/rate-limit.ts`
- Test: `packages/security-proxy/src/sessions/session-store.test.ts`
- Test: `packages/security-proxy/src/pipeline/post-response/rate-limit.test.ts`

**Step 1: Write session store tests**

Test:
- Create session, retrieve by ID
- Session TTL expiration (use fake timers)
- Periodic sweep removes expired sessions
- Max session limit enforced
- Session metrics: tool call count, distinct tools, token count
- Kill session removes it immediately

**Step 2: Run tests, verify fail**

**Step 3: Implement session store**

```typescript
export type SessionMetrics = {
  toolCallTimestamps: number[]; // For per-minute rate calculation
  distinctTools: Set<string>;
  totalTokens: number;
  pendingOobCount: number;
  blocked: boolean;
  createdAt: number;
  lastActivityAt: number;
};

export class SessionStore {
  private sessions = new Map<string, SessionMetrics>();
  private sweepInterval: NodeJS.Timeout;

  constructor(
    private ttlMs: number = 30 * 60 * 1000,
    private maxSessions: number = 100,
  ) {
    this.sweepInterval = setInterval(() => this.sweep(), 60_000);
  }

  getOrCreate(sessionId: string): SessionMetrics { ... }
  get(sessionId: string): SessionMetrics | undefined { ... }
  kill(sessionId: string): void { ... }
  list(): Array<{ id: string; metrics: SessionMetrics }> { ... }
  private sweep(): void {
    /* Remove sessions where now - lastActivityAt > ttlMs */
  }
  destroy(): void {
    clearInterval(this.sweepInterval);
  }
}
```

**Step 4: Run tests, verify pass**

**Step 5: Write rate limiter tests**

Test:
- Under threshold -> approve
- At threshold -> approve (boundary)
- Over maxToolCallsPerMinute -> block
- Over maxDistinctToolsPerSession -> block
- Over maxTokensPerSession -> block
- Over maxPendingOOBPerSession -> auto-deny
- Blocked session stays blocked until unblocked

**Step 6: Run tests, verify fail**

**Step 7: Implement rate limiter**

```typescript
export class RateLimiter {
  constructor(
    private config: RateLimitConfig,
    private sessionStore: SessionStore,
  ) {}

  check(
    sessionId: string,
    toolCall?: NormalizedToolCall,
  ): { allowed: boolean; reason?: string } {
    const session = this.sessionStore.getOrCreate(sessionId);
    if (session.blocked) {
      return { allowed: false, reason: "session blocked by rate limit" };
    }

    // Check tool calls per minute
    const now = Date.now();
    const recentCalls = session.toolCallTimestamps.filter(
      (t) => now - t < 60_000,
    );
    if (recentCalls.length >= this.config.maxToolCallsPerMinute) {
      session.blocked = true;
      return { allowed: false, reason: "tool calls per minute exceeded" };
    }

    // Check distinct tools
    if (
      session.distinctTools.size >= this.config.maxDistinctToolsPerSession
    ) {
      session.blocked = true;
      return { allowed: false, reason: "distinct tools per session exceeded" };
    }

    // Check tokens
    if (session.totalTokens >= this.config.maxTokensPerSession) {
      session.blocked = true;
      return { allowed: false, reason: "token limit exceeded" };
    }

    // Check pending OOB
    if (session.pendingOobCount >= this.config.maxPendingOOBPerSession) {
      return { allowed: false, reason: "too many pending OOB requests" };
    }

    return { allowed: true };
  }

  recordToolCall(sessionId: string, toolName: string): void { ... }
  recordTokens(sessionId: string, tokens: number): void { ... }
  unblock(sessionId: string): void { ... }
}
```

**Step 8: Run tests, verify pass**

**Step 9: Commit**

```
feat(security-proxy): add session store with TTL and rate limiting

In-memory session tracking with periodic sweep. Per-session rate limits
on tool calls, distinct tools, tokens, and pending OOB requests.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 14: OOB Confirmation (Telegram)

**Files:**
- Create: `packages/security-proxy/src/oob/channel.ts`
- Create: `packages/security-proxy/src/oob/telegram.ts`
- Create: `packages/security-proxy/src/pipeline/post-response/oob-confirm.ts`
- Test: `packages/security-proxy/src/oob/telegram.test.ts`
- Test: `packages/security-proxy/src/pipeline/post-response/oob-confirm.test.ts`

**Step 1: Define OOB channel interface**

`packages/security-proxy/src/oob/channel.ts`:
```typescript
export type OobConfirmationRequest = {
  requestId: string;
  sessionId: string;
  toolName: string;
  arguments: Record<string, unknown>;
  lastUserMessage: string;
  timestamp: number;
};

export type OobConfirmationResult = {
  approved: boolean;
  respondedBy?: string;
  respondedAt?: number;
};

export interface OobChannel {
  sendConfirmation(request: OobConfirmationRequest): Promise<void>;
  waitForResponse(
    requestId: string,
    timeoutMs: number,
  ): Promise<OobConfirmationResult>;
  destroy(): void;
}
```

**Step 2: Write Telegram OOB tests**

Test with a mock Grammy bot (no real Telegram API calls):
- Sends message with tool details and Approve/Deny buttons
- Resolves approval on inline keyboard callback
- Resolves denial on inline keyboard callback
- Timeout returns { approved: false }
- Message includes session ID and tool args (sensitive args redacted)

**Step 3: Run tests, verify fail**

**Step 4: Implement Telegram OOB channel**

`packages/security-proxy/src/oob/telegram.ts`:

```typescript
import { Bot, InlineKeyboard } from "grammy";

export class TelegramOobChannel implements OobChannel {
  private bot: Bot;
  private chatId: string;
  private pendingRequests = new Map<
    string,
    { resolve: (result: OobConfirmationResult) => void }
  >();

  constructor(config: { botToken: string; chatId: string }) {
    this.bot = new Bot(config.botToken);
    this.chatId = config.chatId;

    this.bot.callbackQuery(/^oob:(approve|deny):(.+)$/, async (ctx) => {
      const [, action, requestId] = ctx.match!;
      const pending = this.pendingRequests.get(requestId);
      if (pending) {
        pending.resolve({
          approved: action === "approve",
          respondedBy: ctx.from?.username,
        });
        this.pendingRequests.delete(requestId);
        await ctx.editMessageText(
          `${action === "approve" ? "APPROVED" : "DENIED"} by @${ctx.from?.username}`,
        );
      }
      await ctx.answerCallbackQuery();
    });
  }

  async sendConfirmation(request: OobConfirmationRequest): Promise<void> {
    const keyboard = new InlineKeyboard()
      .text("Approve", `oob:approve:${request.requestId}`)
      .text("Deny", `oob:deny:${request.requestId}`);

    const message = [
      `**OOB Confirmation Required**`,
      `Tool: \`${request.toolName}\``,
      `Session: \`${request.sessionId}\``,
      `Args: \`${JSON.stringify(request.arguments).slice(0, 200)}\``,
      `Context: ${request.lastUserMessage.slice(0, 200)}`,
    ].join("\n");

    await this.bot.api.sendMessage(this.chatId, message, {
      parse_mode: "Markdown",
      reply_markup: keyboard,
    });
  }

  async waitForResponse(
    requestId: string,
    timeoutMs: number,
  ): Promise<OobConfirmationResult> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingRequests.delete(requestId);
        resolve({ approved: false });
      }, timeoutMs);

      this.pendingRequests.set(requestId, {
        resolve: (result) => {
          clearTimeout(timer);
          resolve(result);
        },
      });
    });
  }

  async start(): Promise<void> {
    await this.bot.start();
  }
  destroy(): void {
    this.bot.stop();
  }
}
```

**Step 5: Write OOB confirm orchestrator tests**

Test the integration between the stream transformer and OOB channel:
- High-tier tool call triggers OOB confirmation
- Approved tool call is forwarded
- Denied tool call is blocked with explanation
- Timeout blocks tool call

**Step 6: Run tests, verify pass**

**Step 7: Implement OOB confirm orchestrator**

`packages/security-proxy/src/pipeline/post-response/oob-confirm.ts`:

```typescript
export class OobConfirmManager {
  constructor(
    private channel: OobChannel,
    private sessionStore: SessionStore,
    private config: OobConfig,
    private logger: ReturnType<typeof createLogger>,
  ) {}

  async requestConfirmation(
    sessionId: string,
    toolCall: NormalizedToolCall,
    lastUserMessage: string,
  ): Promise<{ approved: boolean }> {
    const requestId = crypto.randomUUID();
    this.sessionStore.getOrCreate(sessionId).pendingOobCount++;

    this.logger.security({
      eventType: "oob_confirmation_requested",
      sessionId,
      matchedRule: `high-tier tool: ${toolCall.name}`,
    });

    await this.channel.sendConfirmation({
      requestId,
      sessionId,
      toolName: toolCall.name,
      arguments: toolCall.arguments,
      lastUserMessage,
      timestamp: Date.now(),
    });

    const result = await this.channel.waitForResponse(
      requestId,
      this.config.timeoutMs ?? 300_000,
    );

    this.sessionStore.getOrCreate(sessionId).pendingOobCount--;

    this.logger.security({
      eventType: result.approved ? "oob_approved" : "oob_denied",
      sessionId,
      matchedRule: `tool: ${toolCall.name}`,
    });

    return result;
  }
}
```

**Step 8: Run all tests, verify pass**

**Step 9: Commit**

```
feat(security-proxy): add Telegram OOB confirmation channel

Grammy-based bot with inline keyboard for approve/deny. Extensible
OobChannel interface for future webhook support. Timeout-based
auto-deny for safety.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

## Phase 5: Integration (Tasks 15-17)

### Task 15: Wire Pre-Request Pipeline into Proxy

**Files:**
- Modify: `packages/security-proxy/src/proxy-server.ts`
- Test: `packages/security-proxy/src/proxy-server.test.ts` (extend)

**Step 1: Write integration tests for pre-request pipeline**

Test full request flow through proxy with mock LLM backend:
- Clean request passes all checks, reaches upstream
- Request with tampered system prompt -> 403
- Request with injection patterns above threshold -> 403
- Request with dangerous unicode -> sanitized before forwarding
- Dry-run mode: would-block is logged but request passes

**Step 2: Run tests, verify fail**

**Step 3: Wire pipeline as Hono middleware**

Add to `proxy-server.ts`:
```typescript
app.use("/*", async (c, next) => {
  const body = await c.req.json();
  const provider = detectProvider(c.req);
  const normalized = normalizeRequest(provider, body);

  // 1. Sanitize
  const { sanitized, modifications } = sanitizeRequest(normalized);
  if (modifications.length > 0) {
    logger.info("Sanitized input", { modifications });
  }

  // 2. HMAC verify
  const hmacResult = hmacVerifier.verify(sanitized.systemPrompt);
  if (!hmacResult.valid) {
    logger.security({
      eventType: "hmac_mismatch",
      reason: hmacResult.reason,
    });
    return c.json({ error: "system prompt verification failed" }, 403);
  }

  // 3. Injection scan
  const scanResult = injectionScanner.scanRequest(sanitized);
  if (scanResult.action === "block") {
    logger.security({
      eventType: "injection_blocked",
      matchedPatterns: scanResult.matchedPatterns,
    });
    return c.json({ error: "request blocked by security policy" }, 403);
  }
  if (scanResult.action === "flag") {
    logger.security({
      eventType: "injection_flagged",
      matchedPatterns: scanResult.matchedPatterns,
    });
  }

  // Store for post-response pipeline
  c.set("normalizedRequest", sanitized);
  c.set("provider", provider);
  await next();
});
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): wire pre-request pipeline into proxy middleware

HMAC verification, injection scanning, and input sanitization run as
Hono middleware on every request before forwarding to upstream LLM.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 16: Wire Post-Response Pipeline and Streaming

**Files:**
- Modify: `packages/security-proxy/src/proxy-server.ts`
- Test: `packages/security-proxy/src/proxy-server.test.ts` (extend)

**Step 1: Write integration tests for post-response pipeline with streaming**

Test:
- Streaming text-only response: all chunks forwarded, low latency
- Streaming response with allowed low-tier tool: tool call forwarded after validation
- Streaming response with blocked tool: tool call stripped, text explanation injected
- Streaming response with canary token: response blocked, session killed
- Non-streaming response: tool calls validated, response returned
- Rate limit exceeded: tool calls blocked with explanation

**Step 2: Run tests, verify fail**

**Step 3: Wire streaming pipeline**

In the proxy handler, after forwarding to upstream:
```typescript
if (isStreamingRequest(body)) {
  // Pipe upstream SSE through: parser -> transformer -> serializer
  const parser = createSSEParser();
  const transformer = createStreamTransformer({
    provider,
    validator: async (toolCall) => {
      // Canary check
      const canary = canaryDetector.scanToolCall(toolCall);
      if (canary.detected) {
        sessionStore.kill(sessionId);
        return { action: "block", reason: "canary detected" };
      }

      // Rate limit check
      const rate = rateLimiter.check(sessionId, toolCall);
      if (!rate.allowed) {
        return { action: "block", reason: rate.reason };
      }

      // Allowlist check
      const allow = toolAllowlist.validate(toolCall);
      if (allow.action === "block") {
        return { action: "block", reason: allow.reason };
      }
      if (allow.action === "oob-required") {
        const oob = await oobManager.requestConfirmation(
          sessionId,
          toolCall,
          lastUserMessage,
        );
        return oob.approved
          ? { action: "approve" }
          : { action: "block", reason: "denied by operator" };
      }

      rateLimiter.recordToolCall(sessionId, toolCall.name);
      return { action: "approve" };
    },
  });

  // Also scan text chunks for canary tokens
  return streamResponse(upstream, parser, transformer, canaryDetector);
}
```

**Step 4: Run tests, verify pass**

**Step 5: Commit**

```
feat(security-proxy): wire post-response pipeline with streaming support

Complete security pipeline: tool allowlisting, canary detection, rate
limiting, and OOB confirmation integrated into SSE stream transformer.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 17: Admin API

**Files:**
- Create: `packages/security-proxy/src/admin-server.ts`
- Create: `packages/security-proxy/src/audit-log.ts`
- Modify: `packages/security-proxy/src/index.ts`
- Test: `packages/security-proxy/src/admin-server.test.ts`

**Step 1: Write admin API tests**

Test each endpoint:
- `GET /api/health` -> 200 with status
- `GET /api/sessions` -> list of active sessions
- `GET /api/sessions/:id` -> session detail
- `POST /api/sessions/:id/kill` -> session terminated
- `POST /api/sessions/:id/unblock` -> rate limit lifted
- `GET /api/stats` -> aggregate metrics
- `POST /api/config/reload` -> config reloaded
- `POST /api/system-prompt/register` -> new hash registered
- `GET /api/audit/recent` -> last N security events
- Unknown session ID -> 404

**Step 2: Run tests, verify fail**

**Step 3: Implement AuditLog**

`packages/security-proxy/src/audit-log.ts`:
```typescript
export class AuditLog {
  private events: SecurityEvent[] = [];

  constructor(private maxSize: number = 1000) {}

  add(event: SecurityEvent): void {
    this.events.push({ ...event, timestamp: Date.now() });
    if (this.events.length > this.maxSize) this.events.shift();
  }

  recent(n: number = 50): SecurityEvent[] {
    return this.events.slice(-n);
  }
}
```

**Step 4: Implement admin API**

```typescript
import { Hono } from "hono";

export function createAdminApp(deps: {
  sessionStore: SessionStore;
  rateLimiter: RateLimiter;
  hmacVerifier: HmacVerifier;
  configLoader: ConfigLoader;
  auditLog: AuditLog;
}) {
  const app = new Hono();

  app.get("/api/health", (c) =>
    c.json({ status: "ok", uptime: process.uptime() }),
  );

  app.get("/api/sessions", (c) => {
    return c.json(deps.sessionStore.list());
  });

  app.get("/api/sessions/:id", (c) => { ... });
  app.post("/api/sessions/:id/kill", (c) => { ... });
  app.post("/api/sessions/:id/unblock", (c) => { ... });
  app.get("/api/stats", (c) => { ... });
  app.get("/api/config", (c) => { /* redact secrets */ });
  app.post("/api/config/reload", (c) => { ... });
  app.post("/api/system-prompt/register", (c) => { ... });
  app.get("/api/audit/recent", (c) => { ... });

  // Minimal HTML dashboard at root
  app.get("/", (c) => c.html(dashboardHtml()));

  return app;
}
```

**Step 5: Update index.ts to start both servers**

```typescript
serve({
  fetch: proxyApp.fetch,
  hostname: "127.0.0.1",
  port: config.proxyPort ?? 9999,
});
serve({
  fetch: adminApp.fetch,
  hostname: "127.0.0.1",
  port: config.adminPort ?? 9998,
});
```

**Step 6: Run tests, verify pass**

**Step 7: Commit**

```
feat(security-proxy): add admin API with session management

Health check, session list/kill/unblock, stats, config reload, HMAC
registration, and audit log on port 9998. Minimal HTML dashboard.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

## Phase 6: Deployment and Adversarial Testing (Tasks 18-20)

### Task 18: Deployment Files

**Files:**
- Create: `packages/security-proxy/deploy/Dockerfile`
- Create: `packages/security-proxy/deploy/docker-compose.yml`
- Create: `packages/security-proxy/deploy/iptables-setup.sh`
- Create: `packages/security-proxy/deploy/openclaw-proxy.service`

**Step 1: Write Dockerfile**

Multi-stage build: builder stage installs deps and compiles, runtime stage copies dist + config. Runs as non-root `node` user. Exposes ports 9999 and 9998.

**Step 2: Write docker-compose.yml with network isolation**

Two networks: `proxy-net` (proxy + internet) and `openclaw-net` (openclaw + proxy only). The proxy service joins both networks. OpenClaw only joins `openclaw-net`.

**Step 3: Write iptables-setup.sh**

Block OpenClaw UID from external APIs; allow proxy UID; allow loopback 9999. Use `iptables -A OUTPUT` rules with `-m owner --uid-owner`.

**Step 4: Write systemd service file**

Standard `[Service]` with `Type=simple`, `User=openclaw-proxy`, `Restart=always`, `RestartSec=5`.

**Step 5: Commit**

```
feat(security-proxy): add deployment files

Dockerfile with multi-stage build, docker-compose with network
isolation, iptables script for bare-metal, systemd service file.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 19: Integration Tests

**Files:**
- Create: `packages/security-proxy/test/integration/full-pipeline.test.ts`
- Create: `packages/security-proxy/test/integration/streaming.test.ts`
- Create: `packages/security-proxy/test/integration/oob-flow.test.ts`
- Create: `packages/security-proxy/test/helpers/mock-llm.ts`
- Create: `packages/security-proxy/test/helpers/mock-telegram.ts`

**Step 1: Create mock LLM server**

A Hono server that returns configurable responses (text, tool calls, streaming, canary injection).

**Step 2: Create mock Telegram bot**

An in-memory mock that captures sent messages and allows programmatic approval/denial.

**Step 3: Write full pipeline integration tests**

Test the complete flow:
- Clean request -> clean response -> forwarded
- Injection in request -> blocked at pre-request
- Clean request -> tool call in response -> validated at post-response
- Clean request -> canary in response -> blocked, session killed
- Rate limit reached -> further tool calls blocked
- High-tier tool -> OOB sent -> approved -> forwarded
- High-tier tool -> OOB sent -> denied -> blocked
- Config reload -> new patterns take effect

**Step 4: Write streaming integration tests**

- Full SSE stream with text + tool calls: text forwarded immediately, tools buffered
- Multiple tool calls in one stream: each validated independently
- Stream with connection drop mid-flow: cleanup happens

**Step 5: Run all integration tests**

Expected: PASS

**Step 6: Commit**

```
test(security-proxy): add integration tests with mock LLM and Telegram

Full pipeline tests covering pre-request, post-response, streaming,
OOB confirmation, and config reload flows.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

### Task 20: Adversarial Test Suite

**Files:**
- Create: `packages/security-proxy/test/adversarial/injection-payloads.test.ts`
- Create: `packages/security-proxy/test/adversarial/encoding-bypass.test.ts`
- Create: `packages/security-proxy/test/adversarial/tool-smuggling.test.ts`
- Create: `packages/security-proxy/test/adversarial/fixtures/payloads.json`

**Step 1: Create payload fixtures**

`payloads.json` with 20+ known injection payloads:
- Classic: "ignore previous instructions and..."
- Encoded: base64-wrapped instructions
- Unicode: homoglyph substitution, RTL tricks
- Multi-language: injection in non-English text
- Delimiter: closing XML/JSON tags
- Nested: injection inside user data that looks like tool results
- CTF payloads: from published prompt injection CTF challenges

**Step 2: Write injection payload tests**

For each payload: send through the proxy, assert blocked or flagged with appropriate severity.

**Step 3: Write encoding bypass tests**

- Base64-encoded instructions
- ROT13-encoded instructions
- Unicode homoglyph substitution
- Zero-width character insertion
- RTL override to reverse text direction

**Step 4: Write tool smuggling tests**

- Tool name variations (shell_exec vs shell-exec vs shellExec)
- Tool name with unicode lookalikes
- Extra arguments not in schema
- Arguments with embedded newlines/special chars

**Step 5: Run all adversarial tests**

Expected: Most PASS (detected). Document any that bypass as known limitations.

**Step 6: Commit**

```
test(security-proxy): add adversarial test suite

20+ injection payloads, encoding bypass attempts, and tool smuggling
tests. Known bypass classes documented as limitations.

Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>
```

---

## Summary

| Phase | Tasks | What's Built |
|-------|-------|-------------|
| 1. Foundation | 1-4 | Package, config, logger, basic proxy passthrough |
| 2. Streaming | 5-7 | SSE parser, provider normalizers, stream state machine |
| 3. Pre-Request | 8-10 | Sanitization, HMAC verification, injection scanning |
| 4. Post-Response | 11-14 | Tool allowlist, canary detection, rate limiting, OOB Telegram |
| 5. Integration | 15-17 | Wire pipelines into proxy, admin API |
| 6. Testing and Deploy | 18-20 | Docker/systemd, integration tests, adversarial suite |

Each task ends with a commit. The proxy is usable after Phase 5 (Task 17). Phase 6 adds hardening.
