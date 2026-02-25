import { Logger } from "tslog";

export type SecurityEvent = {
  eventType: string;
  sessionId?: string;
  matchedRule?: string;
  requestContext?: Record<string, unknown>;
};

/**
 * Deep clones an object and redacts sensitive values.
 * Replaces values under keys matching sensitive patterns with "[REDACTED]".
 * Handles nested objects recursively.
 *
 * Sensitive key patterns (case-insensitive):
 * - authorization, x-api-key, apikey, api_key, token, secret, password
 */
function redact(obj: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (obj === undefined) {
    return undefined;
  }

  // Sensitive key patterns to redact (lowercase for comparison)
  const sensitivePatterns = ["authorization", "x-api-key", "apikey", "api_key", "token", "secret", "password"];

  // Deep clone and redact
  const cloned = JSON.parse(JSON.stringify(obj));

  function redactRecursive(target: unknown): unknown {
    if (target === null || target === undefined) {
      return target;
    }

    if (typeof target === "object") {
      if (Array.isArray(target)) {
        // Recursively process array elements
        return target.map((item) => redactRecursive(item));
      } else {
        // Recursively process object properties
        const result: Record<string, unknown> = {};
        for (const [key, value] of Object.entries(target as Record<string, unknown>)) {
          // Check if key matches sensitive patterns (case-insensitive)
          if (sensitivePatterns.includes(key.toLowerCase())) {
            result[key] = "[REDACTED]";
          } else {
            result[key] = redactRecursive(value);
          }
        }
        return result;
      }
    }

    // Return primitives as-is
    return target;
  }

  return redactRecursive(cloned) as Record<string, unknown>;
}

export function createLogger(name: string) {
  const base = new Logger({ name, type: "json" });

  return {
    debug: (msg: string, meta?: Record<string, unknown>) => base.debug(redact(meta) ?? {}, msg),
    info: (msg: string, meta?: Record<string, unknown>) => base.info(redact(meta) ?? {}, msg),
    warn: (msg: string, meta?: Record<string, unknown>) => base.warn(redact(meta) ?? {}, msg),
    error: (msg: string, meta?: Record<string, unknown>) => base.error(redact(meta) ?? {}, msg),
    security: (event: SecurityEvent) => base.warn(redact(event as Record<string, unknown>) ?? {}, `[SECURITY] ${event.eventType}`),
  };
}
