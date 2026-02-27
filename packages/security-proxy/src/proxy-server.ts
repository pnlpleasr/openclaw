/**
 * Transparent reverse proxy server with pre-request security pipeline.
 *
 * Routes incoming LLM API requests to the correct upstream provider
 * (Anthropic or OpenAI) based on the request body or headers.
 *
 * When a PreRequestPipeline is provided, every POST request passes through:
 *   1. Input sanitization  (strip dangerous unicode from user messages)
 *   2. HMAC verification   (system prompt integrity check)
 *   3. Injection scanning   (cumulative severity scoring against patterns)
 *
 * Blocked requests return 403; flagged requests are logged and forwarded.
 */

import { Hono } from "hono";
import type { ProxyConfig } from "./config/schema.js";
import type { createLogger } from "./logger.js";
import type { Provider, NormalizedRequest } from "./providers/types.js";
import { detectProvider, getUpstreamTarget } from "./providers/types.js";
import { normalizeAnthropicRequest } from "./providers/anthropic.js";
import { normalizeOpenAIRequest } from "./providers/openai.js";
import { stripDangerousChars } from "./pipeline/pre-request/sanitize.js";
import type { HmacVerifier } from "./pipeline/pre-request/hmac-verify.js";
import type { InjectionScanner } from "./pipeline/pre-request/injection-scan.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type PreRequestPipeline = {
  hmacVerifier: HmacVerifier;
  injectionScanner: InjectionScanner;
};

type Env = {
  Variables: {
    parsedBody: Record<string, unknown>;
    detectedProvider: Provider;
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

// ---------------------------------------------------------------------------
// App factory
// ---------------------------------------------------------------------------

export function createProxyApp(
  config: ProxyConfig,
  logger: ReturnType<typeof createLogger>,
  pipeline?: PreRequestPipeline,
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
    if (pipeline) {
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
      const hmacResult = pipeline.hmacVerifier.verify(normalized.systemPrompt);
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
      const scanResult = pipeline.injectionScanner.scanRequest(normalized);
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

    // Store parsed data for downstream handler
    c.set("parsedBody", body);
    c.set("detectedProvider", provider);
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

    // Forward response back to client
    const responseHeaders = new Headers();
    upstream.headers.forEach((value, key) => {
      responseHeaders.set(key, value);
    });

    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders,
    });
  });

  return app;
}
