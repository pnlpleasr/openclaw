#!/usr/bin/env node

/**
 * Entry point for the security proxy sidecar.
 *
 * Instantiates all pipeline components, starts the proxy server (port 9999)
 * and admin server (port 9998), and sets up config hot-reload.
 */

import { serve } from "@hono/node-server";
import { loadConfig, watchConfig } from "./config/loader.js";
import type { ProxyConfig } from "./config/schema.js";
import { createLogger } from "./logger.js";
import { createProxyApp } from "./proxy-server.js";
import type { PreRequestPipeline, PostResponsePipeline } from "./proxy-server.js";
import { createAdminApp } from "./admin-server.js";
import { AuditLog } from "./audit-log.js";
import { HmacVerifier } from "./pipeline/pre-request/hmac-verify.js";
import { InjectionScanner } from "./pipeline/pre-request/injection-scan.js";
import { ToolAllowlist } from "./pipeline/post-response/tool-allowlist.js";
import { CanaryDetector } from "./pipeline/post-response/canary-detect.js";
import { RateLimiter } from "./pipeline/post-response/rate-limit.js";
import { OobConfirmManager } from "./pipeline/post-response/oob-confirm.js";
import { SessionStore } from "./sessions/session-store.js";
import { TelegramOobChannel } from "./oob/telegram.js";
import type { OobChannel } from "./oob/channel.js";

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

const configDir =
  process.env.PROXY_CONFIG_DIR ??
  new URL("../config", import.meta.url).pathname;

let config = loadConfig(configDir);
const logger = createLogger("security-proxy");

logger.info("Starting security proxy", {
  proxyPort: config.proxyPort,
  adminPort: config.adminPort,
});

// ---------------------------------------------------------------------------
// Instantiate pipeline components
// ---------------------------------------------------------------------------

const hmacVerifier = new HmacVerifier({
  secret: config.hmac.secret,
  delimiter: config.hmac.delimiter,
  registeredHashes: config.hmac.registeredHashes,
});

let injectionScanner = new InjectionScanner({
  patterns: config.patterns?.patterns ?? [],
  enforcement: config.injectionScan.enforcement,
  thresholds: config.injectionScan.thresholds,
});

const sessionStore = new SessionStore();

let canaryDetector = new CanaryDetector(config.canaryTokens);

let toolAllowlist = new ToolAllowlist(
  config.toolAllowlist?.tools ?? {},
  injectionScanner,
);

const rateLimiter = new RateLimiter(config.rateLimit, sessionStore);

// OOB channel — only created if Telegram credentials are present
let oobChannel: OobChannel | undefined;
if (config.oob.telegramBotToken && config.oob.telegramChatId) {
  const telegramChannel = new TelegramOobChannel({
    botToken: config.oob.telegramBotToken,
    chatId: config.oob.telegramChatId,
  });
  telegramChannel.start().catch((err) => {
    logger.error("Failed to start Telegram OOB channel", {
      error: err instanceof Error ? err.message : String(err),
    });
  });
  oobChannel = telegramChannel;
  logger.info("Telegram OOB channel started");
} else {
  logger.warn("No Telegram credentials configured — OOB confirmation disabled");
}

// Stub channel that auto-denies when no real channel is configured.
// Tags responses so operators can distinguish auto-deny from human denial.
const noopChannel: OobChannel = {
  async sendConfirmation(request) {
    logger.warn("OOB confirmation requested but no channel configured; auto-denying", {
      toolName: request.toolName,
      sessionId: request.sessionId,
    });
  },
  async waitForResponse() {
    return { approved: false, respondedBy: "noop-channel-auto-deny" };
  },
  destroy() {},
};

const oobManager = new OobConfirmManager(
  oobChannel ?? noopChannel,
  sessionStore,
  { timeoutMs: config.oob.timeoutMs },
  logger,
);

const auditLog = new AuditLog();

// Wire audit log into the logger's security method so all security events
// are captured in both the structured log output AND the audit ring buffer.
const originalSecurity = logger.security.bind(logger);
logger.security = (event) => {
  originalSecurity(event);
  auditLog.add(event);
};

// ---------------------------------------------------------------------------
// Atomic config reload
// ---------------------------------------------------------------------------

/**
 * Rebuild all mutable pipeline components from a new config.
 * Constructs all new instances BEFORE swapping any references,
 * so a constructor failure leaves the pipeline in its previous state.
 */
function applyConfig(newConfig: ProxyConfig): void {
  // Build all new components first — if any constructor throws,
  // no state is mutated.
  const newInjectionScanner = new InjectionScanner({
    patterns: newConfig.patterns?.patterns ?? [],
    enforcement: newConfig.injectionScan.enforcement,
    thresholds: newConfig.injectionScan.thresholds,
  });
  const newCanaryDetector = new CanaryDetector(newConfig.canaryTokens);
  const newToolAllowlist = new ToolAllowlist(
    newConfig.toolAllowlist?.tools ?? {},
    newInjectionScanner,
  );

  // All constructors succeeded — now swap atomically
  config = newConfig;
  injectionScanner = newInjectionScanner;
  canaryDetector = newCanaryDetector;
  toolAllowlist = newToolAllowlist;

  preRequestPipeline.injectionScanner = injectionScanner;
  postResponsePipeline.toolAllowlist = toolAllowlist;
  postResponsePipeline.canaryDetector = canaryDetector;
}

// ---------------------------------------------------------------------------
// Build pipeline objects
// ---------------------------------------------------------------------------

const preRequestPipeline: PreRequestPipeline = {
  hmacVerifier,
  injectionScanner,
};

const postResponsePipeline: PostResponsePipeline = {
  toolAllowlist,
  canaryDetector,
  rateLimiter,
  sessionStore,
  oobManager,
};

// ---------------------------------------------------------------------------
// Create and start servers
// ---------------------------------------------------------------------------

const proxyApp = createProxyApp(
  config,
  logger,
  preRequestPipeline,
  postResponsePipeline,
);

const adminApp = createAdminApp({
  sessionStore,
  rateLimiter,
  hmacVerifier,
  auditLog,
  logger,
  configDir,
  onConfigReload: (dir) => {
    const newConfig = loadConfig(dir);
    applyConfig(newConfig);
    logger.info("Config reloaded via admin API");
  },
});

// Default to loopback for bare-metal safety. In Docker, set PROXY_BIND_HOST=0.0.0.0
// so other containers on the internal network can reach the proxy.
const bindHost = process.env.PROXY_BIND_HOST ?? "127.0.0.1";
const adminBindHost = process.env.ADMIN_BIND_HOST ?? "127.0.0.1";

const proxyServer = serve({
  fetch: proxyApp.fetch,
  hostname: bindHost,
  port: config.proxyPort,
});

const adminServer = serve({
  fetch: adminApp.fetch,
  hostname: adminBindHost,
  port: config.adminPort,
});

logger.info("Security proxy ready", {
  proxyPort: config.proxyPort,
  adminPort: config.adminPort,
});

// ---------------------------------------------------------------------------
// Config hot-reload watcher
// ---------------------------------------------------------------------------

const stopWatcher = watchConfig(configDir, (newConfig) => {
  try {
    applyConfig(newConfig);
    logger.info("Config hot-reloaded from file watcher");
  } catch (err) {
    logger.error("Config hot-reload from file watcher failed, keeping previous config", {
      error: err instanceof Error ? err.message : String(err),
    });
  }
});

// ---------------------------------------------------------------------------
// Graceful shutdown
// ---------------------------------------------------------------------------

let shuttingDown = false;

function shutdown(signal: string): void {
  if (shuttingDown) return;
  shuttingDown = true;

  logger.info(`${signal} received, shutting down`);
  stopWatcher();

  // Close servers to stop accepting new connections and drain in-flight
  proxyServer.close(() => {
    adminServer.close(() => {
      sessionStore.destroy();
      oobChannel?.destroy();
      logger.info("Shutdown complete");
      process.exit(0);
    });
  });

  // Force exit after 10s if graceful shutdown hangs
  setTimeout(() => {
    logger.warn("Graceful shutdown timed out, forcing exit");
    process.exit(1);
  }, 10_000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

process.on("unhandledRejection", (reason) => {
  logger.error("Unhandled promise rejection", {
    error: reason instanceof Error ? reason.message : String(reason),
  });
});
