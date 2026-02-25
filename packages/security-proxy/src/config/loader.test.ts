import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { loadConfig, watchConfig } from "./loader.js";

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

function createFixtureDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "proxy-cfg-test-"));
  return dir;
}

function writeYaml(dir: string, content: string) {
  writeFileSync(join(dir, "proxy-config.yaml"), content, "utf-8");
}

function writePatterns(dir: string) {
  writeFileSync(
    join(dir, "patterns.json"),
    JSON.stringify({
      patterns: [
        {
          id: "rs-001",
          regex: "ignore\\\\s+previous",
          flags: "i",
          severity: 0.9,
          category: "role_spoofing",
        },
      ],
    }),
    "utf-8",
  );
}

function writeAllowlist(dir: string) {
  writeFileSync(
    join(dir, "tools-allowlist.json"),
    JSON.stringify({
      tools: {
        web_search: { tier: "low", argPatterns: {} },
      },
    }),
    "utf-8",
  );
}

const VALID_YAML = `
upstreams:
  - name: anthropic
    baseUrl: https://api.anthropic.com

hmac:
  secret: test-secret

injectionScan:
  patternsFile: patterns.json

oob:
  channel: webhook
`;

function createCompleteFixture(): string {
  const dir = createFixtureDir();
  writeYaml(dir, VALID_YAML);
  writePatterns(dir);
  writeAllowlist(dir);
  return dir;
}

// ---------------------------------------------------------------------------
// loadConfig
// ---------------------------------------------------------------------------

describe("loadConfig", () => {
  let fixtureDir: string;

  afterEach(() => {
    if (fixtureDir) {
      rmSync(fixtureDir, { recursive: true, force: true });
    }
  });

  it("loads and validates config from a fixture directory", () => {
    fixtureDir = createCompleteFixture();
    const config = loadConfig(fixtureDir);

    expect(config.proxyPort).toBe(9999); // default
    expect(config.adminPort).toBe(9998); // default
    expect(config.upstreams).toHaveLength(1);
    expect(config.upstreams[0].name).toBe("anthropic");
    expect(config.hmac.secret).toBe("test-secret");
    expect(config.oob.channel).toBe("webhook");
    expect(config.patterns).toBeDefined();
    expect(config.patterns!.patterns).toHaveLength(1);
    expect(config.toolAllowlist).toBeDefined();
    expect(config.toolAllowlist!.tools.web_search.tier).toBe("low");
  });

  it("returns a fully validated ProxyConfig object", () => {
    fixtureDir = createCompleteFixture();
    const config = loadConfig(fixtureDir);

    // Check that defaults were applied
    expect(config.canaryTokens).toEqual([]);
    expect(config.injectionScan.enforcement).toBe("log-only");
    expect(config.injectionScan.thresholds.block).toBe(0.7);
    expect(config.injectionScan.thresholds.flag).toBe(0.3);
    expect(config.rateLimit.maxToolCallsPerMinute).toBe(10);
    expect(config.oob.timeoutMs).toBe(300_000);
  });

  it("throws when proxy-config.yaml is missing", () => {
    fixtureDir = createFixtureDir();
    writePatterns(fixtureDir);
    writeAllowlist(fixtureDir);

    expect(() => loadConfig(fixtureDir)).toThrow();
  });

  it("throws when patterns.json is missing", () => {
    fixtureDir = createFixtureDir();
    writeYaml(fixtureDir, VALID_YAML);
    writeAllowlist(fixtureDir);

    expect(() => loadConfig(fixtureDir)).toThrow();
  });

  it("throws when tools-allowlist.json is missing", () => {
    fixtureDir = createFixtureDir();
    writeYaml(fixtureDir, VALID_YAML);
    writePatterns(fixtureDir);

    expect(() => loadConfig(fixtureDir)).toThrow();
  });

  it("throws on invalid YAML content", () => {
    fixtureDir = createFixtureDir();
    writeYaml(
      fixtureDir,
      `
upstreams: "not an array"
hmac:
  secret: s
injectionScan:
  patternsFile: patterns.json
oob:
  channel: webhook
`,
    );
    writePatterns(fixtureDir);
    writeAllowlist(fixtureDir);

    expect(() => loadConfig(fixtureDir)).toThrow();
  });
});

// ---------------------------------------------------------------------------
// watchConfig
// ---------------------------------------------------------------------------

describe("watchConfig", () => {
  let fixtureDir: string;
  let cleanup: (() => void) | null = null;

  afterEach(() => {
    if (cleanup) {
      cleanup();
      cleanup = null;
    }
    if (fixtureDir) {
      rmSync(fixtureDir, { recursive: true, force: true });
    }
  });

  it("fires onChange when a config file is updated", async () => {
    fixtureDir = createCompleteFixture();

    const onChange = vi.fn();
    cleanup = watchConfig(fixtureDir, onChange);

    // Wait a moment for the watcher to settle, then update the yaml
    await new Promise((r) => setTimeout(r, 100));

    const updatedYaml = `
proxyPort: 7777
upstreams:
  - name: anthropic
    baseUrl: https://api.anthropic.com
hmac:
  secret: updated-secret
injectionScan:
  patternsFile: patterns.json
oob:
  channel: webhook
`;
    writeFileSync(join(fixtureDir, "proxy-config.yaml"), updatedYaml, "utf-8");

    // Wait for debounce (500ms) + processing time
    await new Promise((r) => setTimeout(r, 2000));

    expect(onChange).toHaveBeenCalled();
    const config = onChange.mock.calls[0][0];
    expect(config.proxyPort).toBe(7777);
    expect(config.hmac.secret).toBe("updated-secret");
  });

  it("logs warning on invalid config change and does not call onChange", async () => {
    fixtureDir = createCompleteFixture();

    const onChange = vi.fn();
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    cleanup = watchConfig(fixtureDir, onChange);

    await new Promise((r) => setTimeout(r, 100));

    // Write invalid YAML (missing required fields)
    writeFileSync(
      join(fixtureDir, "proxy-config.yaml"),
      "invalid: true\n",
      "utf-8",
    );

    // Wait for debounce + processing
    await new Promise((r) => setTimeout(r, 2000));

    expect(onChange).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalled();
    expect(warnSpy.mock.calls[0][0]).toContain("Config reload failed");

    warnSpy.mockRestore();
  });

  it("returns a cleanup function that stops the watcher", async () => {
    fixtureDir = createCompleteFixture();

    const onChange = vi.fn();
    cleanup = watchConfig(fixtureDir, onChange);

    // Stop watching immediately
    cleanup();
    cleanup = null;

    await new Promise((r) => setTimeout(r, 100));

    // Modify the file after cleanup
    const updatedYaml = `
proxyPort: 5555
upstreams:
  - name: anthropic
    baseUrl: https://api.anthropic.com
hmac:
  secret: s
injectionScan:
  patternsFile: patterns.json
oob:
  channel: webhook
`;
    writeFileSync(join(fixtureDir, "proxy-config.yaml"), updatedYaml, "utf-8");

    await new Promise((r) => setTimeout(r, 1500));

    // Should NOT have been called since watcher was stopped
    expect(onChange).not.toHaveBeenCalled();
  });
});
