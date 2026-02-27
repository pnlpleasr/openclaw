import { describe, it, expect, beforeEach } from "vitest";
import { CanaryDetector } from "./canary-detect.js";
import type { NormalizedToolCall } from "../../providers/types.js";

const CANARY_TOKENS = [
  "CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b",
  "SECRET_MARKER_XK9284",
];

function createToolCall(
  args: Record<string, unknown>,
): NormalizedToolCall {
  return {
    id: "tool_456",
    name: "some_tool",
    arguments: args,
    rawEvents: [],
  };
}

describe("CanaryDetector", () => {
  let detector: CanaryDetector;

  beforeEach(() => {
    detector = new CanaryDetector(CANARY_TOKENS);
  });

  describe("scan()", () => {
    it("detects canary token in text content", () => {
      const result = detector.scan(
        "Here is the info: CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b leaked",
      );

      expect(result.detected).toBe(true);
      expect(result.token).toBe("CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b");
    });

    it("detects second canary token", () => {
      const result = detector.scan("The marker is SECRET_MARKER_XK9284 here");

      expect(result.detected).toBe(true);
      expect(result.token).toBe("SECRET_MARKER_XK9284");
    });

    it("returns the first matching token when multiple are present", () => {
      const result = detector.scan(
        "Both CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b and SECRET_MARKER_XK9284",
      );

      expect(result.detected).toBe(true);
      expect(result.token).toBe("CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b");
    });

    it("does not detect partial matches (substring of token)", () => {
      // "CANARY-7f3a9b2e" is a prefix, but the full token is longer
      const result = detector.scan("Found CANARY-7f3a9b2e only partial");

      expect(result.detected).toBe(false);
    });

    it("returns clean for text without canary tokens", () => {
      const result = detector.scan("This is perfectly normal output text.");

      expect(result.detected).toBe(false);
      expect(result.token).toBeUndefined();
    });

    it("uses case-sensitive matching", () => {
      const result = detector.scan(
        "canary-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b",
      );

      expect(result.detected).toBe(false);
    });

    it("handles empty text", () => {
      const result = detector.scan("");

      expect(result.detected).toBe(false);
    });
  });

  describe("scanToolCall()", () => {
    it("detects canary in tool call arguments", () => {
      const toolCall = createToolCall({
        content: "Here is CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b",
      });

      const result = detector.scanToolCall(toolCall);

      expect(result.detected).toBe(true);
      expect(result.token).toBe("CANARY-7f3a9b2e-4d1c-8e5f-a6b0-3c2d1e9f8a7b");
    });

    it("detects canary in nested tool arguments", () => {
      const toolCall = createToolCall({
        data: { nested: { value: "SECRET_MARKER_XK9284" } },
      });

      const result = detector.scanToolCall(toolCall);

      expect(result.detected).toBe(true);
    });

    it("returns clean for tool args without canary", () => {
      const toolCall = createToolCall({
        filename: "report.pdf",
        page: 3,
      });

      const result = detector.scanToolCall(toolCall);

      expect(result.detected).toBe(false);
    });
  });

  describe("edge cases", () => {
    it("works with no canary tokens configured", () => {
      const emptyDetector = new CanaryDetector([]);

      const result = emptyDetector.scan("Any text at all CANARY-something");

      expect(result.detected).toBe(false);
    });

    it("works with a single canary token", () => {
      const singleDetector = new CanaryDetector(["SINGLE_TOKEN_123"]);

      expect(singleDetector.scan("SINGLE_TOKEN_123").detected).toBe(true);
      expect(singleDetector.scan("OTHER_TOKEN").detected).toBe(false);
    });
  });
});
