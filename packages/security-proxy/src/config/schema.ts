/**
 * Zod v4 schemas for the security proxy configuration.
 *
 * Every optional field carries a `.default()` sourced from `./defaults.js`
 * so that partial YAML configs are filled in automatically during parsing.
 */

import { z } from "zod";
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
// Upstream
// ---------------------------------------------------------------------------

export const UpstreamConfigSchema = z.object({
  name: z.enum(["anthropic", "openai"]),
  baseUrl: z.url(),
});

export type UpstreamConfig = z.infer<typeof UpstreamConfigSchema>;

// ---------------------------------------------------------------------------
// HMAC
// ---------------------------------------------------------------------------

export const HmacConfigSchema = z.object({
  secret: z.string(),
  delimiter: z.string().default(DEFAULT_HMAC_DELIMITER),
  registeredHashes: z.array(z.string()).optional(),
});

export type HmacConfig = z.infer<typeof HmacConfigSchema>;

// ---------------------------------------------------------------------------
// Injection scan
// ---------------------------------------------------------------------------

export const InjectionThresholdsSchema = z.object({
  block: z.number().min(0).max(1).default(DEFAULT_INJECTION_BLOCK_THRESHOLD),
  flag: z.number().min(0).max(1).default(DEFAULT_INJECTION_FLAG_THRESHOLD),
});

export type InjectionThresholds = z.infer<typeof InjectionThresholdsSchema>;

export const InjectionScanConfigSchema = z.object({
  patternsFile: z.string(),
  enforcement: z
    .enum(["enforce", "log-only"])
    .default(DEFAULT_INJECTION_ENFORCEMENT),
  thresholds: InjectionThresholdsSchema.default({}),
});

export type InjectionScanConfig = z.infer<typeof InjectionScanConfigSchema>;

// ---------------------------------------------------------------------------
// Tool allowlist
// ---------------------------------------------------------------------------

export const ToolEntrySchema = z.object({
  tier: z.enum(["low", "medium", "high"]),
  argPatterns: z.record(z.string(), z.string()).default({}),
});

export type ToolEntry = z.infer<typeof ToolEntrySchema>;

export const ToolAllowlistConfigSchema = z.object({
  tools: z.record(z.string(), ToolEntrySchema),
});

export type ToolAllowlistConfig = z.infer<typeof ToolAllowlistConfigSchema>;

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

export const RateLimitConfigSchema = z.object({
  maxToolCallsPerMinute: z
    .number()
    .int()
    .positive()
    .default(DEFAULT_MAX_TOOL_CALLS_PER_MINUTE),
  maxDistinctToolsPerSession: z
    .number()
    .int()
    .positive()
    .default(DEFAULT_MAX_DISTINCT_TOOLS_PER_SESSION),
  maxTokensPerSession: z
    .number()
    .int()
    .positive()
    .default(DEFAULT_MAX_TOKENS_PER_SESSION),
  maxPendingOOBPerSession: z
    .number()
    .int()
    .positive()
    .default(DEFAULT_MAX_PENDING_OOB_PER_SESSION),
});

export type RateLimitConfig = z.infer<typeof RateLimitConfigSchema>;

// ---------------------------------------------------------------------------
// Out-of-band confirmation
// ---------------------------------------------------------------------------

export const OobConfigSchema = z.object({
  channel: z.enum(["telegram", "webhook"]),
  telegramBotToken: z.string().optional(),
  telegramChatId: z.string().optional(),
  timeoutMs: z.number().int().positive().default(DEFAULT_OOB_TIMEOUT_MS),
});

export type OobConfig = z.infer<typeof OobConfigSchema>;

// ---------------------------------------------------------------------------
// Injection pattern (from patterns.json)
// ---------------------------------------------------------------------------

export const InjectionPatternSchema = z.object({
  id: z.string(),
  regex: z.string(),
  flags: z.string().default("i"),
  severity: z.number().min(0).max(1),
  category: z.enum([
    "role_spoofing",
    "encoding_attack",
    "prompt_leaking",
    "delimiter_escape",
  ]),
});

export type InjectionPattern = z.infer<typeof InjectionPatternSchema>;

export const PatternsFileSchema = z.object({
  patterns: z.array(InjectionPatternSchema),
});

export type PatternsFile = z.infer<typeof PatternsFileSchema>;

// ---------------------------------------------------------------------------
// Top-level proxy config
// ---------------------------------------------------------------------------

export const ProxyConfigSchema = z.object({
  proxyPort: z.number().int().positive().default(DEFAULT_PROXY_PORT),
  adminPort: z.number().int().positive().default(DEFAULT_ADMIN_PORT),

  upstreams: z.array(UpstreamConfigSchema).min(1),

  hmac: HmacConfigSchema,
  canaryTokens: z.array(z.string()).default([]),

  injectionScan: InjectionScanConfigSchema,
  rateLimit: RateLimitConfigSchema.default({}),
  oob: OobConfigSchema,

  // Resolved at load time from injectionScan.patternsFile
  patterns: PatternsFileSchema.optional(),
  // Resolved at load time from tools-allowlist.json
  toolAllowlist: ToolAllowlistConfigSchema.optional(),
});

export type ProxyConfig = z.infer<typeof ProxyConfigSchema>;
