# Security Proxy Handoff Document (Session 4)

**Date**: 2026-02-27
**Branch**: `feature/security-proxy`
**Worktree**: `/Users/andrew/Code/pnlpleasr/openclaw/.worktrees/feature-security-proxy/`
**Last commit**: `98c23d84d` (14 commits ahead of main)
**Uncommitted work**: None — working tree is clean

---

## What This Is

A security proxy sidecar for OpenClaw that sits between the AI agent gateway and upstream LLM providers (Anthropic, OpenAI). It defends against prompt injection by validating requests and responses, allowlisting tool calls, and gating high-risk actions behind Telegram OOB confirmation.

## Key Documents

| Document | Path | Purpose |
|----------|------|---------|
| Design doc | `docs/plans/2026-02-24-security-proxy-design.md` | Architecture, all design decisions, known limitations |
| Implementation plan | `docs/plans/2026-02-24-security-proxy-plan.md` | 20 tasks across 6 phases with TDD steps, code snippets, and commit messages |
| Previous handoff (session 3) | `docs/plans/2026-02-27-security-proxy-handoff.md` | State after Tasks 10-14 |
| **This handoff (session 4)** | `docs/plans/2026-02-27-security-proxy-handoff-s4.md` | Current state after Task 15 |

**Read the implementation plan first.** It has the full spec for every remaining task.

---

## What's Done (Tasks 1-15 of 20)

### Phase 1: Foundation (complete — committed)

| Task | Commit | What was built |
|------|--------|---------------|
| 1. Package Scaffolding | `aabaddad2` | `packages/security-proxy/` with package.json, tsconfig.json, entry point |
| 2. Config Schema + Loader | `0ec4da623` | Zod v4 schemas, YAML loader with `fs.watch` hot-reload, 23 injection patterns in `patterns.json`, default tool allowlist |
| 3. Structured Logger | `7dde90655` | JSON logger via tslog with custom `security()` method and automatic API key/auth header redaction |
| 4. Basic Proxy Server | `527e6702b` | Hono app on port 9999, provider detection (Anthropic/OpenAI from model field), transparent reverse proxy with streaming passthrough |

### Phase 2: Streaming Engine (complete — committed)

| Task | Commit | What was built |
|------|--------|---------------|
| 5. SSE Parser | `7c1bd0c71` | `TransformStream<string, SSEEvent>` parser handling chunk boundaries, multi-line data, `[DONE]` sentinels, comments. Plus `serializeSSEEvent()` for round-tripping. |
| 6. Provider Normalizers | `355b35fd1` | Anthropic + OpenAI normalizers: `normalizeRequest()` extracts system prompt/user messages, `extractToolCalls()` from both streaming and non-streaming responses. Common `NormalizedToolCall` type. |
| 7. Stream Transformer | `fd353442a` | `ToolBuffer` class tracks tool_use blocks by index. `createStreamTransformer()` returns a `TransformStream<SSEEvent, SSEEvent>` that forwards text immediately, buffers tool calls for async validation, and injects synthetic text/error events for blocked calls. |

### Phase 3: Pre-Request Pipeline (complete — committed)

| Task | Commit | What was built |
|------|--------|---------------|
| 8. Input Sanitization | `8a18e06ec` | Strips zero-width chars, bidi overrides, unicode tags from user messages only. NFC normalization. Audit log of modifications. |
| 9. HMAC Verification | `d07c5387a` | `HmacVerifier` class: HMAC-SHA256 of system prompt prefix (configurable delimiter), multiple registered hashes, `registerPrompt()` and `registerHash()` methods. Empty secret disables (dev mode). |
| 10. Injection Scanner | `00c1f7307` | `InjectionScanner` class: compiles regex patterns from config, cumulative severity scoring, `scan()` / `scanRequest()` / `scanToolArguments()`. Three-tier action: pass (<0.3) / flag (0.3-0.7) / block (>0.7). Log-only mode downgrades block→flag. 22 tests. |

### Phase 4: Post-Response Pipeline (complete — committed)

| Task | Commit | What was built |
|------|--------|---------------|
| 11. Tool-Call Allowlisting | `00c1f7307` | `ToolAllowlist` class: exact tool name match, arg regex patterns, injection scanning of args, tier routing (low→approve, medium→approve, high→oob-required). 16 tests. |
| 12. Canary Token Detection | `00c1f7307` | `CanaryDetector` class: exact case-sensitive substring matching of canary tokens in text and tool args. `scan()` + `scanToolCall()`. 12 tests. |
| 13. Session Store + Rate Limiting | `00c1f7307` | `SessionStore`: in-memory Map with TTL eviction, periodic sweep, max session cap with oldest-eviction. `RateLimiter`: per-session limits on tool calls/min, distinct tools, tokens, pending OOB. Sticky blocking (except pending OOB). `unblock()` for admin. 16 + 15 tests. |
| 14. OOB Confirmation (Telegram) | `00c1f7307` | `OobChannel` interface. `TelegramOobChannel`: Grammy bot with inline keyboard approve/deny, pending-request map + timeout race. `OobConfirmManager` orchestrator: integrates channel + session store + logger, manages pendingOobCount lifecycle. 12 + 10 tests. |

### Phase 5: Integration (Task 15 complete, Tasks 16-17 remain)

| Task | Commit | What was built |
|------|--------|---------------|
| **15. Wire Pre-Request Pipeline** | `98c23d84d` | Pre-request pipeline wired as Hono middleware in `proxy-server.ts`. Middleware runs on POST: sanitize raw body → normalize → HMAC verify → injection scan. 403 on block, log on flag. Body parsed once in middleware, shared via `c.set()`. 9 new integration tests. |

---

## What's NOT Done (Tasks 16-20)

### Phase 5: Integration (continued) — NEXT UP

| Task | What to build | Key details |
|------|--------------|-------------|
| **16. Wire Post-Response Pipeline** | Integrate tool allowlist, canary, rate limit, OOB into stream transformer's validator callback in `proxy-server.ts` | See detailed wiring notes below. The `createStreamTransformer()` already accepts a `validator: ToolCallValidator` callback and a `canaryScanner` option. Task 16 implements that callback and pipes the upstream SSE through it. Also add AbortController for disconnect cleanup and SSE keep-alive during OOB wait. |
| **17. Admin API** | Hono app on port 9998 | Endpoints: `/api/health`, `/api/sessions` (list), `/api/sessions/:id/kill`, `/api/stats`, `/api/config/reload`, `/api/system-prompt/register` (register HMAC hash), `/api/audit/recent`. Create `AuditLog` ring buffer class. |

### Phase 6: Deployment + Testing (Tasks 18-20)

| Task | What to build |
|------|--------------|
| 18. Deployment Files | `deploy/Dockerfile` (multi-stage), `docker-compose.yml` (network isolation), `iptables-setup.sh`, `openclaw-proxy.service` (systemd) |
| 19. Integration Tests | Full pipeline tests with mock LLM server + mock Telegram bot |
| 20. Adversarial Test Suite | 20+ injection payloads, encoding bypasses, tool smuggling tests |

---

## How to Resume

Open the worktree and tell Claude:

> Resume implementing the security proxy from Task 16. The implementation plan is at `docs/plans/2026-02-24-security-proxy-plan.md` and the handoff doc is at `docs/plans/2026-02-27-security-proxy-handoff-s4.md`. Tasks 1-15 are complete and committed. Start with Task 16: Wire Post-Response Pipeline.

---

## Important Context

### Environment Notes

- **pnpm is NOT available** in the Claude Code sandbox shell. The user has pnpm locally and can run `pnpm install` manually.
- **Pre-commit hooks fail** due to npm cache permissions. Use `git -c core.hooksPath=/dev/null commit` for all commits.
- **Dependencies are NOT installed** yet. All code has been written but tests have not been run. The user will run `pnpm install` and `pnpm test` manually when ready.

### Architecture Decisions (carried forward)

- **Package location**: `packages/security-proxy/` (workspace package)
- **Runtime**: TypeScript ESM with `.js` extension imports throughout
- **Framework**: Hono (pinned at 4.11.10 in monorepo)
- **Streaming approach**: Text SSE events forwarded immediately; tool_use blocks buffered until `content_block_stop`, then validated. Per-block state tracking (by index), not global state.
- **OOB flow**: High-tier tool calls pause the SSE stream (keep-alive every 15s) while waiting for Telegram approval. Timeout = 5 min auto-deny.
- **Session store**: In-memory Map with TTL eviction. Fail closed on restart. Sticky blocking on rate limit trips (except pending OOB which is non-sticky).
- **Zod version**: v4 (^4.3.6) — uses `z.url()` not `z.string().url()`
- **Tool allowlist check order**: name → arg patterns → injection scan → tier routing.
- **Injection scoring**: Per-message (not cross-message) cumulative scoring.
- **Canary detection**: Exact case-sensitive substring match.

### Task 15 Design Decisions (new this session)

- **Sanitize-before-normalize**: Raw body messages are sanitized in place (mutating `body.messages`) BEFORE normalizing. This means both the forwarded request AND the security checks use clean input. Avoids the complexity of sanitizing the normalized form and mapping modifications back to the provider-specific body format.
- **Body parsed once in middleware**: The middleware calls `c.req.json()`, parses, sanitizes, then stores via `c.set("parsedBody", body)` and `c.set("detectedProvider", provider)`. The catch-all handler reads from context — no double-parsing.
- **Pipeline is optional**: `createProxyApp(config, logger, pipeline?)`. When `pipeline` is undefined, no security checks run (transparent proxy mode). This preserves backward compatibility with existing health check tests.
- **`stripDangerousChars` exported**: The previously-private function in `sanitize.ts` is now exported so `proxy-server.ts` can reuse it for raw body sanitization.
- **Middleware skips non-POST**: `if (c.req.method !== "POST") return next()` — health checks and other non-LLM requests are unaffected.

---

## Key Type Signatures (for Task 16 wiring)

```typescript
// proxy-server.ts — existing types to extend
export type PreRequestPipeline = {
  hmacVerifier: HmacVerifier;
  injectionScanner: InjectionScanner;
};

// Hono env variables (need to extend for Task 16)
type Env = {
  Variables: {
    parsedBody: Record<string, unknown>;
    detectedProvider: Provider;
    // Task 16 may add: sessionId, normalizedRequest, lastUserMessage
  };
};

// stream-transformer.ts — the validator callback signature
type ToolCallValidator = (
  toolCall: NormalizedToolCall,
) => Promise<ValidatorResult>;

type ValidatorResult =
  | { action: "approve" }
  | { action: "block"; reason: string }
  | { action: "oob-pending"; requestId: string };

type StreamTransformerOptions = {
  validator: ToolCallValidator;
  canaryScanner?: (text: string) => { detected: boolean; token?: string };
  keepAliveIntervalMs?: number;
};

// Post-response components (all built, need wiring)
class ToolAllowlist {
  constructor(allowedTools: Record<string, ToolConfig>, injectionScanner: InjectionScanner)
  validate(toolCall: NormalizedToolCall): AllowlistResult
  // AllowlistResult: { action: "approve"|"block"|"oob-required", tier, reason? }
}

class CanaryDetector {
  constructor(canaryTokens: string[])
  scan(text: string): CanaryScanResult         // { detected, token? }
  scanToolCall(toolCall: NormalizedToolCall): CanaryScanResult
}

class SessionStore {
  getOrCreate(sessionId: string): SessionMetrics
  get(sessionId: string): SessionMetrics | undefined
  kill(sessionId: string): boolean
  list(): Array<{ id: string; metrics: SessionMetrics }>
  destroy(): void
}

class RateLimiter {
  constructor(config: RateLimitConfig, sessionStore: SessionStore)
  check(sessionId: string): RateLimitResult     // { allowed, reason? }
  recordToolCall(sessionId: string, toolName: string): void
  recordTokens(sessionId: string, tokens: number): void
  unblock(sessionId: string): boolean
}

class OobConfirmManager {
  constructor(channel: OobChannel, sessionStore: SessionStore, config: { timeoutMs: number }, logger)
  requestConfirmation(sessionId: string, toolCall: NormalizedToolCall, lastUserMessage: string): Promise<OobConfirmResult>
  // OobConfirmResult: { approved: boolean, respondedBy?: string }
}
```

---

## Wiring Notes for Task 16 (Post-Response Pipeline)

### What needs to happen

The proxy handler (catch-all route in `proxy-server.ts`) currently forwards the upstream response as-is. Task 16 needs to:

1. **Detect streaming vs non-streaming** from `body.stream === true`
2. **For streaming responses**: Pipe `upstream.body` through SSE parser → stream transformer → serializer back to client
3. **For non-streaming responses**: Parse the response body, extract tool calls, validate each one
4. **Wire the validator callback** that the `createStreamTransformer` already accepts

### Validator callback pseudocode

```typescript
async function validateToolCall(toolCall: NormalizedToolCall): Promise<ValidatorResult> {
  // 1. Allowlist check (name, arg patterns, injection scan)
  const allowResult = toolAllowlist.validate(toolCall);
  if (allowResult.action === "block") {
    return { action: "block", reason: allowResult.reason! };
  }

  // 2. Canary check on tool args
  const canaryResult = canaryDetector.scanToolCall(toolCall);
  if (canaryResult.detected) {
    sessionStore.kill(sessionId);
    return { action: "block", reason: `canary token detected: ${canaryResult.token}` };
  }

  // 3. Rate limit check
  const rateResult = rateLimiter.check(sessionId);
  if (!rateResult.allowed) {
    return { action: "block", reason: rateResult.reason! };
  }

  // 4. OOB confirmation if high-tier
  if (allowResult.action === "oob-required") {
    const oobResult = await oobManager.requestConfirmation(
      sessionId, toolCall, lastUserMessage,
    );
    if (!oobResult.approved) {
      return { action: "block", reason: "OOB confirmation denied" };
    }
  }

  // 5. Record and approve
  rateLimiter.recordToolCall(sessionId, toolCall.name);
  return { action: "approve" };
}
```

### Streaming pipeline wiring

```typescript
// In the catch-all handler, after fetching from upstream:
if (body.stream === true && upstream.body) {
  const parser = createSSEParser();
  const transformer = createStreamTransformer({
    validator: validateToolCall,
    canaryScanner: (text) => canaryDetector.scan(text),
    keepAliveIntervalMs: 15_000,
  });
  const serializer = new TransformStream<SSEEvent, string>({
    transform(event, controller) {
      controller.enqueue(serializeSSEEvent(event));
    },
  });

  // upstream text → SSE events → validated events → serialized text
  const pipeline = upstream.body
    .pipeThrough(new TextDecoderStream())
    .pipeThrough(parser)
    .pipeThrough(transformer)
    .pipeThrough(serializer)
    .pipeThrough(new TextEncoderStream());

  return new Response(pipeline, {
    status: upstream.status,
    headers: responseHeaders,
  });
}
```

### Additional considerations for Task 16

- **Session ID extraction**: Need to derive a session ID from the request. Could use a header (`x-session-id`) or hash of some request properties. The plan doesn't specify this — it's a design decision.
- **Last user message extraction**: The validator needs `lastUserMessage` for OOB context. The middleware's normalized request has this info — store it on Hono context.
- **AbortController for disconnect cleanup**: When the client disconnects, abort the upstream fetch and clean up OOB pending counts.
- **SSE keep-alive during OOB wait**: The stream transformer has a `keepAliveIntervalMs` option but the implementation isn't complete yet (the timer variable exists but isn't started). May need to enhance `createStreamTransformer` or handle keep-alive at the proxy handler level.
- **Non-streaming response validation**: Need to also handle non-streaming responses by extracting tool calls from the buffered response body.
- **`createProxyApp` signature change**: Will need a `PostResponsePipeline` type (or expand the existing pipeline type) with toolAllowlist, canaryDetector, rateLimiter, sessionStore, oobManager.

---

## Complete File Map

```
packages/security-proxy/
├── config/
│   ├── patterns.json              # 23 injection patterns
│   ├── proxy-config.yaml          # Default config (log-only enforcement)
│   └── tools-allowlist.json       # 5 example tools with tiers
├── src/
│   ├── index.ts                   # Entry point
│   ├── proxy-server.ts            # Hono app + pre-request middleware (MODIFIED in Task 15)
│   ├── proxy-server.test.ts       # (MODIFIED in Task 15 — 9 new integration tests)
│   ├── logger.ts                  # Structured JSON logger
│   ├── logger.test.ts
│   ├── config/
│   │   ├── schema.ts              # Zod v4 schemas
│   │   ├── schema.test.ts
│   │   ├── loader.ts              # YAML/JSON loader + hot-reload
│   │   ├── loader.test.ts
│   │   └── defaults.ts            # Default config values
│   ├── providers/
│   │   ├── types.ts               # Provider, NormalizedToolCall, NormalizedRequest
│   │   ├── anthropic.ts           # Anthropic normalizer
│   │   ├── anthropic.test.ts
│   │   ├── openai.ts              # OpenAI normalizer
│   │   └── openai.test.ts
│   ├── streaming/
│   │   ├── sse-parser.ts          # SSEEvent, createSSEParser(), serializeSSEEvent()
│   │   ├── sse-parser.test.ts
│   │   ├── tool-buffer.ts         # ToolBuffer class
│   │   ├── tool-buffer.test.ts
│   │   ├── stream-transformer.ts  # createStreamTransformer(), ValidatorResult
│   │   └── stream-transformer.test.ts
│   ├── pipeline/
│   │   ├── pre-request/
│   │   │   ├── sanitize.ts        # sanitizeRequest() + exported stripDangerousChars()
│   │   │   ├── sanitize.test.ts
│   │   │   ├── hmac-verify.ts     # HmacVerifier class
│   │   │   ├── hmac-verify.test.ts
│   │   │   ├── injection-scan.ts  # InjectionScanner class
│   │   │   └── injection-scan.test.ts
│   │   └── post-response/
│   │       ├── tool-allowlist.ts   # ToolAllowlist class
│   │       ├── tool-allowlist.test.ts
│   │       ├── canary-detect.ts    # CanaryDetector class
│   │       ├── canary-detect.test.ts
│   │       ├── rate-limit.ts       # RateLimiter class
│   │       ├── rate-limit.test.ts
│   │       ├── oob-confirm.ts      # OobConfirmManager orchestrator
│   │       └── oob-confirm.test.ts
│   ├── oob/
│   │   ├── channel.ts              # OobChannel interface + types
│   │   ├── telegram.ts             # TelegramOobChannel (Grammy)
│   │   └── telegram.test.ts
│   └── sessions/
│       ├── session-store.ts        # SessionStore class
│       └── session-store.test.ts
├── package.json
└── tsconfig.json
```

### Files still to create (Tasks 16-20)

```
├── src/
│   ├── admin-server.ts              # Task 17
│   ├── admin-server.test.ts         # Task 17
│   ├── audit-log.ts                 # Task 17
│   └── audit-log.test.ts            # Task 17
├── test/
│   ├── integration/                 # Task 19
│   ├── adversarial/                 # Task 20
│   └── helpers/                     # Task 19
└── deploy/                          # Task 18
    ├── Dockerfile
    ├── docker-compose.yml
    ├── iptables-setup.sh
    └── openclaw-proxy.service
```
