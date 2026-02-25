import { serve } from "@hono/node-server";
import { createProxyApp } from "./proxy-server.js";
import { loadConfig } from "./config/loader.js";
import { createLogger } from "./logger.js";

const configDir =
  process.env.PROXY_CONFIG_DIR ??
  new URL("../config", import.meta.url).pathname;

const config = loadConfig(configDir);
const logger = createLogger("security-proxy");

logger.info(`Starting security proxy on port ${config.proxyPort}`);

const app = createProxyApp(config, logger);

serve({
  fetch: app.fetch,
  hostname: "127.0.0.1",
  port: config.proxyPort,
});

logger.info("Security proxy ready", { port: config.proxyPort });
