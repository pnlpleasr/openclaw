/**
 * Config loader: reads YAML + JSON files from a config directory,
 * validates them with Zod, and supports hot-reload via `fs.watch`.
 */

import { readFileSync, watch, type FSWatcher } from "node:fs";
import { join, resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import {
  ProxyConfigSchema,
  PatternsFileSchema,
  ToolAllowlistConfigSchema,
  type ProxyConfig,
} from "./schema.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function readJson(filePath: string): unknown {
  const raw = readFileSync(filePath, "utf-8");
  return JSON.parse(raw);
}

function readYaml(filePath: string): unknown {
  const raw = readFileSync(filePath, "utf-8");
  return parseYaml(raw);
}

// ---------------------------------------------------------------------------
// loadConfig
// ---------------------------------------------------------------------------

/**
 * Load and validate the full proxy configuration from a config directory.
 *
 * Expected directory layout:
 *   <configDir>/proxy-config.yaml   -- main YAML config
 *   <configDir>/patterns.json       -- injection detection patterns
 *   <configDir>/tools-allowlist.json -- tool tier/arg allowlist
 *
 * @throws {Error} If any required file is missing or validation fails.
 */
export function loadConfig(configDir: string): ProxyConfig {
  const dir = resolve(configDir);

  // 1. Read the main YAML config
  const yamlPath = join(dir, "proxy-config.yaml");
  const raw = readYaml(yamlPath) as Record<string, unknown>;

  // 2. Read patterns.json (path may be relative to configDir)
  const patternsRelPath =
    (raw.injectionScan as Record<string, unknown> | undefined)?.patternsFile ??
    "patterns.json";
  const patternsPath = join(dir, patternsRelPath as string);
  const patternsRaw = readJson(patternsPath);
  const patterns = PatternsFileSchema.parse(patternsRaw);

  // 3. Read tools-allowlist.json
  const allowlistPath = join(dir, "tools-allowlist.json");
  const allowlistRaw = readJson(allowlistPath);
  const toolAllowlist = ToolAllowlistConfigSchema.parse(allowlistRaw);

  // 4. Merge resolved sub-configs into the raw object and validate
  const merged = {
    ...raw,
    patterns,
    toolAllowlist,
  };

  return ProxyConfigSchema.parse(merged);
}

// ---------------------------------------------------------------------------
// watchConfig
// ---------------------------------------------------------------------------

/**
 * Watch the config directory for changes, debounce, and reload.
 *
 * - On successful reload, calls `onChange` with the new config.
 * - On validation error, logs a warning and keeps the previous config.
 * - Returns a cleanup function that stops the watcher.
 */
export function watchConfig(
  configDir: string,
  onChange: (config: ProxyConfig) => void,
): () => void {
  const DEBOUNCE_MS = 500;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let watcher: FSWatcher | null = null;

  const dir = resolve(configDir);

  watcher = watch(dir, { recursive: false }, (_event, _filename) => {
    // Debounce rapid successive events (editors often write multiple times)
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      try {
        const config = loadConfig(dir);
        onChange(config);
      } catch (err) {
        console.warn(
          "[security-proxy] Config reload failed, keeping previous config:",
          err instanceof Error ? err.message : err,
        );
      }
    }, DEBOUNCE_MS);
  });

  // Return cleanup function
  return () => {
    if (timer) clearTimeout(timer);
    if (watcher) {
      watcher.close();
      watcher = null;
    }
  };
}
