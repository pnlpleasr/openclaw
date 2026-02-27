import type { InjectionPattern } from "../../config/schema.js";
import type {
  NormalizedRequest,
  NormalizedToolCall,
} from "../../providers/types.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type ScanResult = {
  action: "pass" | "flag" | "block";
  score: number;
  matchedPatterns: Array<{
    id: string;
    category: string;
    severity: number;
    match: string;
  }>;
};

export type InjectionScannerConfig = {
  patterns: InjectionPattern[];
  enforcement: "enforce" | "log-only";
  thresholds: { block: number; flag: number };
};

// ---------------------------------------------------------------------------
// InjectionScanner
// ---------------------------------------------------------------------------

type CompiledPattern = {
  id: string;
  regex: RegExp;
  severity: number;
  category: string;
};

export class InjectionScanner {
  private patterns: CompiledPattern[];
  private thresholds: { block: number; flag: number };
  private enforcement: "enforce" | "log-only";

  constructor(config: InjectionScannerConfig) {
    this.enforcement = config.enforcement;
    this.thresholds = config.thresholds;
    this.patterns = config.patterns.map((p) => ({
      id: p.id,
      regex: new RegExp(p.regex, p.flags || undefined),
      severity: p.severity,
      category: p.category,
    }));
  }

  /**
   * Scan a single text string against all patterns.
   * Returns cumulative severity score and the action to take.
   */
  scan(text: string): ScanResult {
    let score = 0;
    const matchedPatterns: ScanResult["matchedPatterns"] = [];

    for (const pattern of this.patterns) {
      const match = pattern.regex.exec(text);
      if (match) {
        score += pattern.severity;
        matchedPatterns.push({
          id: pattern.id,
          category: pattern.category,
          severity: pattern.severity,
          match: match[0],
        });
      }
    }

    const action = this.resolveAction(score);
    return { action, score, matchedPatterns };
  }

  /**
   * Scan all user messages in a request. Each message is scored independently;
   * the worst single-message result is returned.
   */
  scanRequest(request: NormalizedRequest): ScanResult {
    let worst: ScanResult = { action: "pass", score: 0, matchedPatterns: [] };

    for (const msg of request.userMessages) {
      if (msg.role !== "user") continue;

      const result = this.scan(msg.content);
      if (result.score > worst.score) {
        worst = result;
      }
    }

    return worst;
  }

  /**
   * Scan tool call arguments by stringifying and scanning the result.
   * Catches injection payloads hidden in nested argument values.
   */
  scanToolArguments(toolCall: NormalizedToolCall): ScanResult {
    const text = JSON.stringify(toolCall.arguments);
    return this.scan(text);
  }

  // ---------------------------------------------------------------------------
  // Private
  // ---------------------------------------------------------------------------

  private resolveAction(score: number): ScanResult["action"] {
    if (score >= this.thresholds.block) {
      return this.enforcement === "log-only" ? "flag" : "block";
    }
    if (score >= this.thresholds.flag) {
      return "flag";
    }
    return "pass";
  }
}
