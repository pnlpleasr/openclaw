/**
 * Provider detection and upstream routing types.
 *
 * Identifies the LLM provider from the request body or headers,
 * and resolves the upstream target URL for proxying.
 */

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

export type Provider = "anthropic" | "openai";

// ---------------------------------------------------------------------------
// Upstream target
// ---------------------------------------------------------------------------

export type UpstreamTarget = {
  provider: Provider;
  baseUrl: string;
  path: string;
};

// ---------------------------------------------------------------------------
// Normalized types (used by later pipeline stages)
// ---------------------------------------------------------------------------

export type NormalizedToolCall = {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
  rawEvents: Array<{ event?: string; data: string; raw: string }>;
};

export type NormalizedRequest = {
  provider: Provider;
  systemPrompt: string | undefined;
  userMessages: Array<{ role: string; content: string }>;
  model: string;
  stream: boolean;
  raw: unknown;
};

// ---------------------------------------------------------------------------
// detectProvider
// ---------------------------------------------------------------------------

/**
 * Detect the LLM provider from the request body and/or headers.
 *
 * Resolution order:
 * 1. `x-provider` header (explicit override)
 * 2. `model` field in the JSON body (prefix matching)
 * 3. Default to "anthropic"
 */
export function detectProvider(
  body: Record<string, unknown>,
  headers?: Headers,
): Provider {
  // 1. Explicit header override
  const headerProvider = headers?.get("x-provider")?.toLowerCase();
  if (headerProvider === "openai") return "openai";
  if (headerProvider === "anthropic") return "anthropic";

  // 2. Infer from the model field
  const model = typeof body.model === "string" ? body.model.toLowerCase() : "";

  if (model.startsWith("claude") || model.startsWith("anthropic")) {
    return "anthropic";
  }

  if (model.startsWith("gpt") || model.startsWith("openai") || model.startsWith("o1") || model.startsWith("o3")) {
    return "openai";
  }

  // 3. Default
  return "anthropic";
}

// ---------------------------------------------------------------------------
// getUpstreamTarget
// ---------------------------------------------------------------------------

/**
 * Resolve the upstream target URL for a given provider.
 *
 * @throws {Error} If no upstream is configured for the provider.
 */
export function getUpstreamTarget(
  provider: Provider,
  upstreams: Array<{ name: string; baseUrl: string }>,
  path: string,
): UpstreamTarget {
  const upstream = upstreams.find((u) => u.name === provider);
  if (!upstream) {
    throw new Error(`No upstream configured for provider: ${provider}`);
  }
  return { provider, baseUrl: upstream.baseUrl, path };
}
