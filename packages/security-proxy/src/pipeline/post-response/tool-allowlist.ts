import type { NormalizedToolCall } from "../../providers/types.js";
import type { InjectionScanner } from "../pre-request/injection-scan.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type Tier = "low" | "medium" | "high";

export type ToolConfig = {
  tier: Tier;
  argPatterns: Record<string, string>;
};

export type AllowlistResult = {
  action: "approve" | "block" | "oob-required";
  tier: Tier;
  reason?: string;
};

// ---------------------------------------------------------------------------
// ToolAllowlist
// ---------------------------------------------------------------------------

export class ToolAllowlist {
  constructor(
    private allowedTools: Record<string, ToolConfig>,
    private injectionScanner: InjectionScanner,
  ) {}

  /**
   * Validate a tool call against the allowlist.
   *
   * Check order:
   * 1. Tool name must be in the allowlist (exact match)
   * 2. Arguments must match configured regex patterns
   * 3. Arguments must pass injection scanning
   * 4. Route by tier: low/medium -> approve, high -> oob-required
   */
  validate(toolCall: NormalizedToolCall): AllowlistResult {
    const tool = this.allowedTools[toolCall.name];

    // 1. Unknown tool — block immediately
    if (!tool) {
      return {
        action: "block",
        tier: "high",
        reason: `unknown tool: ${toolCall.name}`,
      };
    }

    const tier = tool.tier;

    // 2. Validate argument patterns
    for (const [arg, pattern] of Object.entries(tool.argPatterns)) {
      const value = String(toolCall.arguments[arg] ?? "");
      if (!new RegExp(pattern).test(value)) {
        return {
          action: "block",
          tier,
          reason: `arg ${arg} failed pattern: ${pattern}`,
        };
      }
    }

    // 3. Scan arguments for injection
    const scan = this.injectionScanner.scanToolArguments(toolCall);
    if (scan.action === "block") {
      return {
        action: "block",
        tier,
        reason: `injection in args: ${scan.matchedPatterns.map((p) => p.id).join(", ")}`,
      };
    }

    // 4. Route by tier
    if (tier === "high") {
      return { action: "oob-required", tier };
    }

    return { action: "approve", tier };
  }
}
