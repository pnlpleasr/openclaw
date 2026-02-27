import type { NormalizedToolCall } from "../../providers/types.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type CanaryScanResult = {
  detected: boolean;
  token?: string;
};

// ---------------------------------------------------------------------------
// CanaryDetector
// ---------------------------------------------------------------------------

export class CanaryDetector {
  constructor(private canaryTokens: string[]) {}

  /**
   * Scan text for any configured canary token.
   * Uses exact, case-sensitive substring matching.
   */
  scan(text: string): CanaryScanResult {
    for (const token of this.canaryTokens) {
      if (text.includes(token)) {
        return { detected: true, token };
      }
    }
    return { detected: false };
  }

  /**
   * Scan tool call arguments for canary tokens.
   * Stringifies the arguments object to catch tokens in nested values.
   */
  scanToolCall(toolCall: NormalizedToolCall): CanaryScanResult {
    return this.scan(JSON.stringify(toolCall.arguments));
  }
}
