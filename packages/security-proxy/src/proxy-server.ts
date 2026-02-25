/**
 * Transparent reverse proxy server.
 *
 * Routes incoming LLM API requests to the correct upstream provider
 * (Anthropic or OpenAI) based on the request body or headers.
 *
 * Currently a pure passthrough -- no security checks are applied yet.
 * Later tasks will insert pre-request and post-response pipeline stages.
 */

import { Hono } from "hono";
import type { ProxyConfig } from "./config/schema.js";
import type { createLogger } from "./logger.js";
import { detectProvider, getUpstreamTarget } from "./providers/types.js";

export function createProxyApp(
  config: ProxyConfig,
  logger: ReturnType<typeof createLogger>,
) {
  const app = new Hono();

  // ------------------------------------------------------------------
  // Health check
  // ------------------------------------------------------------------

  app.get("/health", (c) => c.json({ status: "ok" }));

  // ------------------------------------------------------------------
  // Catch-all reverse proxy
  // ------------------------------------------------------------------

  app.all("/*", async (c) => {
    // 1. Read the JSON body
    let body: Record<string, unknown>;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    // 2. Detect provider and resolve upstream
    const provider = detectProvider(body, c.req.raw.headers);
    const target = getUpstreamTarget(provider, config.upstreams, c.req.path);
    const upstreamUrl = `${target.baseUrl}${target.path}`;

    logger.debug("Proxying request", {
      provider,
      upstream: upstreamUrl,
      method: c.req.method,
    });

    // 3. Build forwarded headers
    const forwardedHeaders = new Headers();
    c.req.raw.headers.forEach((value, key) => {
      if (key.toLowerCase() !== "host") {
        forwardedHeaders.set(key, value);
      }
    });
    forwardedHeaders.set("host", new URL(target.baseUrl).host);
    forwardedHeaders.set("x-forwarded-for", "127.0.0.1");

    // 4. Forward to upstream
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

    // 5. Forward response back to client (streaming or buffered)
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
