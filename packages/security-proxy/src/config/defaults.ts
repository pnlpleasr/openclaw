/**
 * Default configuration values for the security proxy.
 * These are used by Zod schemas via `.default()` to fill in optional fields.
 */

// -- Proxy server defaults --
export const DEFAULT_PROXY_PORT = 9999;
export const DEFAULT_ADMIN_PORT = 9998;

// -- HMAC defaults --
export const DEFAULT_HMAC_DELIMITER = "<!-- dynamic content below -->";

// -- Injection scan defaults --
export const DEFAULT_INJECTION_ENFORCEMENT = "log-only" as const;
export const DEFAULT_INJECTION_BLOCK_THRESHOLD = 0.7;
export const DEFAULT_INJECTION_FLAG_THRESHOLD = 0.3;

// -- Rate limit defaults --
export const DEFAULT_MAX_TOOL_CALLS_PER_MINUTE = 10;
export const DEFAULT_MAX_DISTINCT_TOOLS_PER_SESSION = 15;
export const DEFAULT_MAX_TOKENS_PER_SESSION = 500_000;
export const DEFAULT_MAX_PENDING_OOB_PER_SESSION = 3;

// -- OOB defaults --
export const DEFAULT_OOB_TIMEOUT_MS = 300_000; // 5 minutes
