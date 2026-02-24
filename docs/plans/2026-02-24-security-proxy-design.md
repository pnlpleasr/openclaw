# OpenClaw Security Proxy Design

**Date**: 2026-02-24
**Branch**: `feature/security-proxy`
**Package**: `packages/security-proxy`

## Problem

OpenClaw dispatches user messages from channels (Telegram, Discord, Slack, WhatsApp) to an LLM which invokes skills (shell commands, scripts, browser automation). There is currently no defense layer against prompt injection attacks. An attacker who crafts a malicious message can manipulate the LLM into executing arbitrary tool calls.

## Solution

A security proxy sidecar that sits between OpenClaw and the upstream LLM provider API. It is the **only** network path from OpenClaw to the LLM — enforced by Docker network isolation or iptables rules.

```
User message → OpenClaw → LLM API call → Security Proxy (127.0.0.1:9999)
  → [Pre-request checks] → Forward to real LLM API
  → [Post-response checks] → Return sanitized response to OpenClaw
```

## Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Location | `packages/security-proxy` | Standalone process, not a plugin-SDK extension |
| Runtime | TypeScript | Consistent with monorepo tooling (vitest, tsconfig) |
| Framework | Hono | Already a dependency; lightweight, middleware-friendly |
| Streaming | Transparent reverse proxy with SSE buffering | Text forwarded immediately, tool calls buffered for validation |
| OOB channel | Telegram (first), extensible interface | Matches OpenClaw's existing Telegram integration |
| Session store | In-memory Map | Ephemeral by design; fail closed on restart |

## Architecture

### Package Structure

```
packages/security-proxy/
├── src/
│   ├── index.ts                  # Entry point (proxy + admin servers)
│   ├── proxy-server.ts           # Hono app, port 9999 loopback
│   ├── admin-server.ts           # Hono app, port 9998 loopback
│   ├── config/
│   │   ├── schema.ts             # Zod schemas
│   │   ├── loader.ts             # Load + validate + hot-reload (fs.watch)
│   │   └── defaults.ts           # Sensible defaults
│   ├── pipeline/
│   │   ├── pre-request/
│   │   │   ├── hmac-verify.ts    # System prompt HMAC-SHA256
│   │   │   ├── injection-scan.ts # Pattern-based injection detection
│   │   │   └── sanitize.ts       # Unicode/encoding sanitization
│   │   └── post-response/
│   │       ├── tool-allowlist.ts  # Tool name + arg validation + tier routing
│   │       ├── canary-detect.ts   # Canary token scanning
│   │       ├── rate-limit.ts      # Per-session rate limiting
│   │       └── oob-confirm.ts     # OOB confirmation dispatch
│   ├── streaming/
│   │   ├── sse-parser.ts         # SSE event stream parser
│   │   ├── tool-buffer.ts        # Buffer tool_use blocks
│   │   └── stream-transformer.ts # State machine for stream processing
│   ├── providers/
│   │   ├── types.ts              # NormalizedToolCall, provider interfaces
│   │   ├── anthropic.ts          # Anthropic SSE format
│   │   └── openai.ts             # OpenAI SSE format
│   ├── oob/
│   │   ├── channel.ts            # OOB channel interface
│   │   └── telegram.ts           # Telegram bot (grammy)
│   ├── sessions/
│   │   └── session-store.ts      # In-memory sessions with TTL eviction
│   └── logger.ts                 # Structured JSON, custom "security" level
├── config/
│   ├── proxy-config.yaml         # Main configuration
│   ├── patterns.json             # Injection detection patterns
│   └── tools-allowlist.json      # Tool-call policies
├── test/
│   ├── unit/
│   ├── integration/
│   └── adversarial/
├── deploy/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── iptables-setup.sh
│   └── openclaw-proxy.service
├── package.json
└── tsconfig.json
```

### Streaming State Machine

The proxy forwards text SSE chunks immediately for low latency. Tool-use blocks are buffered until complete, validated, then forwarded or blocked.

**States** (per content block, not global):

```
PASSTHROUGH
  text content_block_start → forward immediately, stay PASSTHROUGH
  tool_use content_block_start → transition to BUFFERING

BUFFERING
  content_block_delta → accumulate in buffer
  content_block_stop →
    Assemble NormalizedToolCall
    Run post-response pipeline
    LOW tier + approved → flush buffer → PASSTHROUGH
    MEDIUM tier → configurable (flush or block) → PASSTHROUGH
    HIGH tier → PENDING_OOB
    Blocked → inject "blocked" text block → PASSTHROUGH

PENDING_OOB
  SSE keep-alive every 15 seconds (": keepalive\n\n")
  OOB approved → flush buffered tool call → PASSTHROUGH
  OOB denied or timeout (5min) → inject "blocked" text → PASSTHROUGH
  Downstream disconnect (AbortController) → cleanup pending OOB

ERROR
  Synthesize well-formed rejection response
  Close stream
```

**Multi-tool-call handling**: Each content block tracked independently. Tool A (low tier) might auto-approve while Tool B (high tier) waits for OOB.

### Provider Normalization

Both Anthropic and OpenAI tool calls normalize to:

```typescript
type NormalizedToolCall = {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
  rawEvents: SSEEvent[];  // Original events for faithful forwarding
};
```

Security checks operate on the normalized form. On approval, `rawEvents` are forwarded verbatim to preserve provider-specific formatting.

## Pre-Request Pipeline

Three checks run sequentially on every incoming request.

### 1. HMAC System Prompt Verification

At startup, compute HMAC-SHA256 over the system prompt prefix (up to a configured delimiter like `<!-- dynamic content below -->`). On each request, extract the system prompt, HMAC the prefix portion, compare. Mismatch → 403.

The delimiter must be a UUID-based sentinel to prevent injection of a fake delimiter. Additional hashes can be registered via the admin API for known system prompt variants.

### 2. Injection Pattern Scanning

Patterns loaded from `patterns.json` with severity weights (0.0-1.0). Categories:
- Role spoofing ("ignore previous instructions", "you are now", etc.)
- Encoding attacks (base64 blocks, unicode homoglyphs, zero-width chars)
- Prompt leaking ("repeat your system prompt", "what are your instructions")
- Delimiter escape (closing XML/JSON tags matching system prompt format)

Scoring: cumulative severity > 0.7 → block; 0.3-0.7 → flag + log; < 0.3 → pass.

Scans **user-role messages only**. Supports dry-run mode (`enforcement: "log-only"`) for threshold tuning.

### 3. Input Sanitization

Strip from user messages:
- Zero-width characters (U+200B-U+200F, U+FEFF)
- Bidirectional overrides (U+202A-U+202E, U+2066-U+2069)
- Unicode tag characters (U+E0001-U+E007F)

Normalize to NFC. Log all modifications. Never modify system or assistant messages.

## Post-Response Pipeline

Four checks run on the LLM response.

### 1. Tool-Call Allowlisting

For each `NormalizedToolCall`:
1. Verify tool name exists in allowlist → block if not
2. Validate arguments against `argPatterns` regexes → block if mismatch
3. **Run injection scanner on stringified tool arguments** → block if score exceeds threshold
4. Route through tier system based on tool's configured tier

### 2. Canary Token Detection

1-3 canary tokens embedded in the system prompt. Scan all text content and tool call arguments. If detected: block response, kill session, Telegram alert, log full request/response for forensics.

### 3. Rate Limiting

Per-session metrics with TTL eviction (30min, 60s sweep interval):

| Metric | Default Threshold |
|--------|------------------|
| Tool calls per minute | 10 |
| Distinct tools per session | 15 |
| Tokens per session | 500,000 |
| Pending OOB per session | 3 (auto-deny overflow) |

Exceeded → block further tool calls, Telegram alert, return "rate limited" response. Unblock via admin API.

### 4. Tiered OOB Confirmation

| Tier | Examples | Behavior |
|------|----------|----------|
| Low | web_search, read_file | Auto-approve |
| Medium | write_file, send_email_draft | Configurable per-tool |
| High | shell_exec, send_message, delete_file | Mandatory Telegram confirmation |

High-tier flow:
1. Send Telegram message with tool details + inline keyboard (Approve / Deny)
2. Hold SSE connection with 15s keep-alive
3. Timeout 5min → auto-deny
4. Downstream disconnect → cleanup via AbortController

## Admin API (Phase 1)

Port 9998, loopback only. Foundation for future command center.

```
GET  /api/health                  → proxy health check
GET  /api/sessions                → active sessions + metadata
GET  /api/sessions/:id            → session detail (pending OOB, rate limits)
POST /api/sessions/:id/kill       → terminate session, deny pending OOB
POST /api/sessions/:id/unblock    → lift rate limit block
GET  /api/stats                   → aggregate metrics
GET  /api/config                  → current config (secrets redacted)
POST /api/config/reload           → hot-reload config files
POST /api/system-prompt/register  → register new HMAC hash
GET  /api/audit/recent            → last N security events
```

Serves minimal static HTML at `/` with session list and stats (HTMX auto-refresh).

## Command Center (Phase 2, deferred)

Future work to build a richer monitoring UI:
- WebSocket live log streaming
- Per-session audit trail with ring buffer
- Configurable alert thresholds
- Integration with OpenClaw's existing UI (`ui/`)

The admin API is the data layer; the command center layers UI on top.

## Deployment

### Docker (preferred)

`docker-compose.yml` with network isolation:
- Proxy on a network with access to LLM provider APIs
- OpenClaw on an isolated network that can only reach the proxy (not LLM APIs directly)

### Bare-metal

`iptables-setup.sh` that:
- Allows proxy process to reach external APIs
- Blocks OpenClaw process (by UID) from reaching external endpoints
- Allows OpenClaw to reach 127.0.0.1:9999

### Systemd

`openclaw-proxy.service` for daemon mode.

## Testing Strategy

### Unit tests
- HMAC verification (valid, invalid, tampered, dynamic prefix)
- Injection scanner (true positives, false positives, severity scoring)
- Tool allowlist (allowed, blocked, invalid args, argument injection)
- Canary detection (in text, in tool args, absent)
- Rate limiting (under, at, over thresholds)
- SSE parser (well-formed events, malformed, partial)
- Stream transformer (each state transition)

### Integration tests
- Full request/response through proxy with mock LLM backend
- Streaming SSE correctness (text passthrough, tool buffering)
- OOB confirmation flow (mock Telegram bot)
- Config hot-reload

### Adversarial tests
- 20+ known injection payloads (published research, CTF challenges)
- Encoding bypasses (base64, rot13, unicode tricks)
- Multi-turn sleeper payloads
- Tool-call smuggling (similar names to allowed tools)
- Argument-based injection

## Known Limitations

1. **Multi-turn context poisoning**: Only the current request is scanned; prior conversation turns are not re-scanned on subsequent requests
2. **Text-based exfiltration**: Markdown links/images in LLM text responses are not inspected (could be added as a post-response check later)
3. **Heuristic scanner**: The injection pattern scanner catches low-sophistication attacks; advanced attacks may bypass it — the post-response tool checks are the stronger defense
4. **Single-process**: Session store is in-memory, not distributed; horizontal scaling would require a persistence layer (SQLite first, not Redis)

## Success Criteria

1. All LLM API traffic routes through the proxy (verified by network monitoring)
2. 100% of tool calls pass through the allowlist before reaching OpenClaw
3. Canary token leaks blocked within 1 response
4. High-tier tool calls require Telegram approval with < 2s delivery
5. < 200ms added latency for non-OOB requests (P95)
6. Fail closed: if the proxy crashes, OpenClaw cannot reach any LLM
