/**
 * Transparent reverse proxy server with pre-request and post-response
 * security pipelines.
 *
 * Routes incoming LLM API requests to the correct upstream provider
 * (Anthropic or OpenAI) based on the request body or headers.
 *
 * When a PreRequestPipeline is provided, every POST request passes through:
 *   1. Input sanitization  (strip dangerous unicode from user messages)
 *   2. HMAC verification   (system prompt integrity check)
 *   3. Injection scanning   (cumulative severity scoring against patterns)
 *
 * When a PostResponsePipeline is provided, every LLM response passes through:
 *   4. Tool-call allowlisting  (name, arg patterns, injection scan)
 *   5. Canary token detection   (in text and tool args)
 *   6. Rate limiting            (per-session tool call / token budgets)
 *   7. OOB confirmation         (Telegram approval for high-tier tools)
 *
 * Blocked requests return 403; flagged requests are logged and forwarded.
 * Blocked tool calls are replaced with explanatory text blocks.
 */

import { Hono } from "hono";
import type { ProxyConfig } from "./config/schema.js";
import type { createLogger } from "./logger.js";
import type { Provider, NormalizedRequest, NormalizedToolCall } from "./providers/types.js";
import { detectProvider, getUpstreamTarget } from "./providers/types.js";
import { normalizeAnthropicRequest, extractToolCallsFromAnthropicResponse } from "./providers/anthropic.js";
import { normalizeOpenAIRequest, extractToolCallsFromOpenAIResponse } from "./providers/openai.js";
import { stripDangerousChars } from "./pipeline/pre-request/sanitize.js";
import type { HmacVerifier } from "./pipeline/pre-request/hmac-verify.js";
import type { InjectionScanner } from "./pipeline/pre-request/injection-scan.js";
import type { ToolAllowlist } from "./pipeline/post-response/tool-allowlist.js";
import type { CanaryDetector } from "./pipeline/post-response/canary-detect.js";
import type { RateLimiter } from "./pipeline/post-response/rate-limit.js";
import type { OobConfirmManager } from "./pipeline/post-response/oob-confirm.js";
import type { SessionStore } from "./sessions/session-store.js";
import { createSSEParser, serializeSSEEvent } from "./streaming/sse-parser.js";
import type { SSEEvent } from "./streaming/sse-parser.js";
import { createStreamTransformer } from "./streaming/stream-transformer.js";
import type { ValidatorResult } from "./streaming/stream-transformer.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type PreRequestPipeline = {
  hmacVerifier: HmacVerifier;
  injectionScanner: InjectionScanner;
};

export type PostResponsePipeline = {
  toolAllowlist: ToolAllowlist;
  canaryDetector: CanaryDetector;
  rateLimiter: RateLimiter;
  sessionStore: SessionStore;
  oobManager: OobConfirmManager;
};

type Env = {
  Variables: {
    parsedBody: Record<string, unknown>;
    detectedProvider: Provider;
    sessionId: string;
    lastUserMessage: string;
  };
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function normalizeRequest(
  provider: Provider,
  body: Record<string, unknown>,
): NormalizedRequest {
  switch (provider) {
    case "anthropic":
      return normalizeAnthropicRequest(body);
    case "openai":
      return normalizeOpenAIRequest(body);
  }
}

/**
 * Strip dangerous unicode characters from user messages in the raw body.
 * Mutates the body in place so the forwarded request is also sanitized.
 */
function sanitizeRawUserMessages(
  body: Record<string, unknown>,
): Array<{ index: number; removed: number }> {
  const messages = Array.isArray(body.messages)
    ? (body.messages as Array<Record<string, unknown>>)
    : [];
  const log: Array<{ index: number; removed: number }> = [];

  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    if (msg.role !== "user") continue;

    if (typeof msg.content === "string") {
      const { text, removed } = stripDangerousChars(msg.content);
      const normalized = text.normalize("NFC");
      if (removed.length > 0 || normalized !== msg.content) {
        log.push({ index: i, removed: removed.length });
        msg.content = normalized;
      }
    } else if (Array.isArray(msg.content)) {
      // Handle content block arrays: [{ type: "text", text: "..." }, ...]
      for (const block of msg.content as Array<Record<string, unknown>>) {
        if (block.type === "text" && typeof block.text === "string") {
          const { text, removed } = stripDangerousChars(block.text);
          const normalized = text.normalize("NFC");
          if (removed.length > 0 || normalized !== (block.text as string)) {
            log.push({ index: i, removed: removed.length });
            block.text = normalized;
          }
        }
      }
    }
  }

  return log;
}

/**
 * Extract the last user message from the request body for OOB context.
 */
function extractLastUserMessage(body: Record<string, unknown>): string {
  const messages = Array.isArray(body.messages)
    ? (body.messages as Array<Record<string, unknown>>)
    : [];

  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (msg.role === "user") {
      if (typeof msg.content === "string") return msg.content;
      if (Array.isArray(msg.content)) {
        const textParts = (msg.content as Array<Record<string, unknown>>)
          .filter((b) => b.type === "text" && typeof b.text === "string")
          .map((b) => b.text as string);
        if (textParts.length > 0) return textParts.join("\n");
      }
    }
  }
  return "";
}

/**
 * Extract tool calls from a non-streaming response based on provider.
 */
function extractToolCalls(
  provider: Provider,
  responseBody: Record<string, unknown>,
): NormalizedToolCall[] {
  switch (provider) {
    case "anthropic":
      return extractToolCallsFromAnthropicResponse(responseBody);
    case "openai":
      return extractToolCallsFromOpenAIResponse(responseBody);
  }
}

// ---------------------------------------------------------------------------
// App factory
// ---------------------------------------------------------------------------

export function createProxyApp(
  config: ProxyConfig,
  logger: ReturnType<typeof createLogger>,
  preRequestPipeline?: PreRequestPipeline,
  postResponsePipeline?: PostResponsePipeline,
) {
  const app = new Hono<Env>();

  // ------------------------------------------------------------------
  // Health check
  // ------------------------------------------------------------------

  app.get("/health", (c) => c.json({ status: "ok" }));

  // ------------------------------------------------------------------
  // Pre-request middleware: parse body, sanitize, validate
  // ------------------------------------------------------------------

  app.use("/*", async (c, next) => {
    // Only process POST requests (LLM API calls)
    if (c.req.method !== "POST") return next();

    // 1. Parse request body
    let body: Record<string, unknown>;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    // 2. Detect provider
    const provider = detectProvider(body, c.req.raw.headers);

    // 3. Run security pipeline (when configured)
    if (preRequestPipeline) {
      // 3a. Sanitize raw body (mutates in place)
      const sanitizeMods = sanitizeRawUserMessages(body);
      if (sanitizeMods.length > 0) {
        logger.info("Sanitized input", {
          modifications: sanitizeMods,
        });
      }

      // 3b. Normalize the (now-clean) body for security checks
      const normalized = normalizeRequest(provider, body);

      // 3c. HMAC verification
      const hmacResult = preRequestPipeline.hmacVerifier.verify(normalized.systemPrompt);
      if (!hmacResult.valid) {
        logger.security({
          eventType: "hmac_mismatch",
          matchedRule: hmacResult.reason,
        });
        return c.json(
          { error: "system prompt verification failed" },
          403,
        );
      }

      // 3d. Injection scanning
      const scanResult = preRequestPipeline.injectionScanner.scanRequest(normalized);
      if (scanResult.action === "block") {
        logger.security({
          eventType: "injection_blocked",
          matchedRule: scanResult.matchedPatterns
            .map((p) => p.id)
            .join(", "),
          requestContext: {
            score: scanResult.score,
            patterns: scanResult.matchedPatterns,
          },
        });
        return c.json(
          { error: "request blocked by security policy" },
          403,
        );
      }
      if (scanResult.action === "flag") {
        logger.security({
          eventType: "injection_flagged",
          matchedRule: scanResult.matchedPatterns
            .map((p) => p.id)
            .join(", "),
          requestContext: {
            score: scanResult.score,
            patterns: scanResult.matchedPatterns,
          },
        });
      }
    }

    // 4. Extract session ID and last user message for post-response pipeline
    const sessionId =
      c.req.header("x-session-id") ?? crypto.randomUUID();
    const lastUserMessage = extractLastUserMessage(body);

    // Store parsed data for downstream handler
    c.set("parsedBody", body);
    c.set("detectedProvider", provider);
    c.set("sessionId", sessionId);
    c.set("lastUserMessage", lastUserMessage);
    await next();
  });

  // ------------------------------------------------------------------
  // Catch-all reverse proxy
  // ------------------------------------------------------------------

  app.all("/*", async (c) => {
    const body = c.get("parsedBody");
    const provider = c.get("detectedProvider");

    if (!body || !provider) {
      return c.json({ error: "Request not processed by middleware" }, 500);
    }

    const target = getUpstreamTarget(provider, config.upstreams, c.req.path);
    const upstreamUrl = `${target.baseUrl}${target.path}`;

    logger.debug("Proxying request", {
      provider,
      upstream: upstreamUrl,
      method: c.req.method,
    });

    // Build forwarded headers
    const forwardedHeaders = new Headers();
    c.req.raw.headers.forEach((value, key) => {
      if (key.toLowerCase() !== "host") {
        forwardedHeaders.set(key, value);
      }
    });
    forwardedHeaders.set("host", new URL(target.baseUrl).host);
    forwardedHeaders.set("x-forwarded-for", "127.0.0.1");

    // Forward to upstream (body may have been sanitized by middleware)
    let upstream: Response;
    try {
      upstream = await fetch(upstreamUrl, {
        method: c.req.method,
        headers: forwardedHeaders,
        body: JSON.stringify(body),
      });
    } catch (err) {
      logger.error("Upstream request failed", {
        provider,
        upstream: upstreamUrl,
        error: err instanceof Error ? err.message : String(err),
      });
      return c.json({ error: "Upstream request failed" }, 502);
    }

    // Forward response headers
    const responseHeaders = new Headers();
    upstream.headers.forEach((value, key) => {
      responseHeaders.set(key, value);
    });

    // ------------------------------------------------------------------
    // Post-response pipeline
    // ------------------------------------------------------------------

    // Without post-response pipeline: transparent passthrough
    if (!postResponsePipeline) {
      return new Response(upstream.body, {
        status: upstream.status,
        headers: responseHeaders,
      });
    }

    const sessionId = c.get("sessionId");
    const lastUserMessage = c.get("lastUserMessage");
    const {
      toolAllowlist,
      canaryDetector,
      rateLimiter,
      sessionStore,
      oobManager,
    } = postResponsePipeline;

    // Ensure session exists
    sessionStore.getOrCreate(sessionId);

    // ---- Streaming response ----
    if (body.stream === true && upstream.body) {
      const validateToolCall = async (
        toolCall: NormalizedToolCall,
      ): Promise<ValidatorResult> => {
        // 1. Allowlist check (name, arg patterns, injection scan)
        const allowResult = toolAllowlist.validate(toolCall);
        if (allowResult.action === "block") {
          logger.security({
            eventType: "tool_blocked",
            sessionId,
            matchedRule: allowResult.reason ?? `unknown tool: ${toolCall.name}`,
          });
          return { action: "block", reason: allowResult.reason ?? "blocked by allowlist" };
        }

        // 2. Canary check on tool args
        const canaryResult = canaryDetector.scanToolCall(toolCall);
        if (canaryResult.detected) {
          logger.security({
            eventType: "canary_in_tool_args",
            sessionId,
            matchedRule: `canary: ${canaryResult.token}`,
          });
          sessionStore.kill(sessionId);
          return { action: "block", reason: `canary token detected: ${canaryResult.token}` };
        }

        // 3. Rate limit check
        const rateResult = rateLimiter.check(sessionId);
        if (!rateResult.allowed) {
          logger.security({
            eventType: "rate_limit_exceeded",
            sessionId,
            matchedRule: rateResult.reason ?? "rate limit exceeded",
          });
          return { action: "block", reason: rateResult.reason ?? "rate limit exceeded" };
        }

        // 4. OOB confirmation if high-tier
        if (allowResult.action === "oob-required") {
          const oobResult = await oobManager.requestConfirmation(
            sessionId,
            toolCall,
            lastUserMessage,
          );
          if (!oobResult.approved) {
            return { action: "block", reason: "OOB confirmation denied" };
          }
        }

        // 5. Record and approve
        rateLimiter.recordToolCall(sessionId, toolCall.name);
        return { action: "approve" };
      };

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

    // ---- Non-streaming response ----
    const responseText = await upstream.text();
    let responseBody: Record<string, unknown>;
    try {
      responseBody = JSON.parse(responseText) as Record<string, unknown>;
    } catch {
      // Not valid JSON — pass through raw text
      return new Response(responseText, {
        status: upstream.status,
        headers: responseHeaders,
      });
    }

    // Extract and validate tool calls
    const toolCalls = extractToolCalls(provider, responseBody);

    if (toolCalls.length > 0) {
      // Validate each tool call and modify response body
      const contentArray = Array.isArray(responseBody.content)
        ? [...(responseBody.content as Array<Record<string, unknown>>)]
        : [];

      const newContent: Array<Record<string, unknown>> = [];

      for (const block of contentArray) {
        // Pass through non-tool blocks
        if (block.type !== "tool_use") {
          newContent.push(block);
          continue;
        }

        // Find the matching normalized tool call
        const toolCall = toolCalls.find(
          (tc) =>
            tc.name === block.name &&
            tc.id === (block.id ?? block.tool_use_id),
        );

        if (!toolCall) {
          newContent.push(block);
          continue;
        }

        // Run validation pipeline
        // 1. Allowlist
        const allowResult = toolAllowlist.validate(toolCall);
        if (allowResult.action === "block") {
          logger.security({
            eventType: "tool_blocked",
            sessionId,
            matchedRule: allowResult.reason ?? `unknown tool: ${toolCall.name}`,
          });
          newContent.push({
            type: "text",
            text: `[Security Proxy] Tool call "${toolCall.name}" was blocked: ${allowResult.reason}`,
          });
          continue;
        }

        // 2. Canary check
        const canaryResult = canaryDetector.scanToolCall(toolCall);
        if (canaryResult.detected) {
          logger.security({
            eventType: "canary_in_tool_args",
            sessionId,
            matchedRule: `canary: ${canaryResult.token}`,
          });
          sessionStore.kill(sessionId);
          newContent.push({
            type: "text",
            text: `[Security Proxy] Tool call "${toolCall.name}" was blocked: canary token detected`,
          });
          continue;
        }

        // 3. Rate limit
        const rateResult = rateLimiter.check(sessionId);
        if (!rateResult.allowed) {
          logger.security({
            eventType: "rate_limit_exceeded",
            sessionId,
            matchedRule: rateResult.reason ?? "rate limit exceeded",
          });
          newContent.push({
            type: "text",
            text: `[Security Proxy] Tool call "${toolCall.name}" was blocked: ${rateResult.reason}`,
          });
          continue;
        }

        // 4. OOB if high-tier
        if (allowResult.action === "oob-required") {
          const oobResult = await oobManager.requestConfirmation(
            sessionId,
            toolCall,
            lastUserMessage,
          );
          if (!oobResult.approved) {
            newContent.push({
              type: "text",
              text: `[Security Proxy] Tool call "${toolCall.name}" was blocked: OOB confirmation denied`,
            });
            continue;
          }
        }

        // Approved — record and keep
        rateLimiter.recordToolCall(sessionId, toolCall.name);
        newContent.push(block);
      }

      responseBody.content = newContent;
    }

    // Check for canary tokens in text content of non-streaming response
    if (Array.isArray(responseBody.content)) {
      for (const block of responseBody.content as Array<Record<string, unknown>>) {
        if (block.type === "text" && typeof block.text === "string") {
          const canaryResult = canaryDetector.scan(block.text);
          if (canaryResult.detected) {
            logger.security({
              eventType: "canary_in_text",
              sessionId,
              matchedRule: `canary: ${canaryResult.token}`,
            });
            sessionStore.kill(sessionId);
            return c.json(
              { error: "Response blocked: canary token detected" },
              403,
            );
          }
        }
      }
    }

    return c.json(responseBody, upstream.status as any);
  });

  return app;
}
