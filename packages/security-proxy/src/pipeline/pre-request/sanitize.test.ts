import { describe, it, expect } from "vitest";
import { sanitizeRequest } from "./sanitize.js";
import type { NormalizedRequest } from "../../providers/types.js";

describe("sanitizeRequest", () => {
  // Helper to create a normalized request
  function createRequest(messages: Array<{ role: string; content: string }>): NormalizedRequest {
    return {
      provider: "anthropic",
      systemPrompt: "You are helpful.",
      userMessages: messages,
      model: "claude-3-sonnet",
      stream: false,
      raw: {},
    };
  }

  describe("dangerous character stripping", () => {
    it("strips zero-width space (U+200B) from user message", () => {
      const request = createRequest([
        { role: "user", content: "Hello\u200BWorld" }, // ZWS
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("HelloWorld");
      expect(result.modifications).toHaveLength(1);
      expect(result.modifications[0]).toMatchObject({
        messageIndex: 0,
        original: "Hello\u200BWorld",
        sanitized: "HelloWorld",
      });
      expect(result.modifications[0].removedChars).toHaveLength(1);
      expect(result.modifications[0].removedChars[0]).toMatchObject({
        char: "\u200B",
        codepoint: "U+200B",
        position: 5,
      });
    });

    it("strips ZWNJ (U+200C) from user message", () => {
      const request = createRequest([
        { role: "user", content: "Test\u200CString" }, // ZWNJ
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("TestString");
      expect(result.modifications[0].removedChars[0].codepoint).toBe("U+200C");
    });

    it("strips ZWJ (U+200D) from user message", () => {
      const request = createRequest([
        { role: "user", content: "Emoji\u200DTest" }, // ZWJ
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("EmojiTest");
      expect(result.modifications[0].removedChars[0].codepoint).toBe("U+200D");
    });

    it("strips BOM (U+FEFF) from user message", () => {
      const request = createRequest([
        { role: "user", content: "\uFEFFBOM" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("BOM");
      expect(result.modifications[0].removedChars[0].codepoint).toBe("U+FEFF");
    });

    it("strips RTL override (U+202E) from user message", () => {
      const request = createRequest([
        { role: "user", content: "Normal\u202EOverride" }, // RLO
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("NormalOverride");
      expect(result.modifications[0].removedChars[0].codepoint).toBe("U+202E");
    });

    it("strips all bidi isolate characters (U+2066-U+2069)", () => {
      const request = createRequest([
        { role: "user", content: "LRI\u2066RLI\u2067FSI\u2068PDI\u2069End" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("LRIRLIFSIPDIEnd");
      expect(result.modifications[0].removedChars).toHaveLength(4);
      expect(result.modifications[0].removedChars.map((c) => c.codepoint)).toEqual([
        "U+2066",
        "U+2067",
        "U+2068",
        "U+2069",
      ]);
    });

    it("strips Unicode tag characters (U+E0001)", () => {
      const request = createRequest([
        { role: "user", content: "Tag\uE0001Test" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("TagTest");
      expect(result.modifications[0].removedChars[0].codepoint).toBe("U+E0001");
    });
  });

  describe("normalization", () => {
    it("applies NFC normalization", () => {
      // é (e + combining acute accent) -> é (precomposed)
      const decomposed = "caf\u00E9"; // é as precomposed
      const request = createRequest([{ role: "user", content: decomposed }]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe(decomposed.normalize("NFC"));
    });
  });

  describe("role filtering", () => {
    it("does not sanitize system-role messages", () => {
      const request = createRequest([
        { role: "system", content: "System\u200BPrompt" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("System\u200BPrompt");
      expect(result.modifications).toHaveLength(0);
    });

    it("does not sanitize assistant-role messages", () => {
      const request = createRequest([
        { role: "assistant", content: "Assistant\u200BResponse" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("Assistant\u200BResponse");
      expect(result.modifications).toHaveLength(0);
    });

    it("only sanitizes user-role messages", () => {
      const request = createRequest([
        { role: "system", content: "System\u200BMessage" },
        { role: "user", content: "User\u200BMessage" },
        { role: "assistant", content: "Assistant\u200BMessage" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("System\u200BMessage");
      expect(result.sanitized.userMessages[1].content).toBe("UserMessage");
      expect(result.sanitized.userMessages[2].content).toBe("Assistant\u200BMessage");
      expect(result.modifications).toHaveLength(1);
      expect(result.modifications[0].messageIndex).toBe(1);
    });
  });

  describe("edge cases", () => {
    it("leaves normal ASCII text unchanged", () => {
      const request = createRequest([
        { role: "user", content: "Hello, World!" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("Hello, World!");
      expect(result.modifications).toHaveLength(0);
    });

    it("preserves normal unicode text (CJK, emoji)", () => {
      const request = createRequest([
        { role: "user", content: "你好 世界 🚀 😀" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("你好 世界 🚀 😀");
      expect(result.modifications).toHaveLength(0);
    });

    it("handles empty string", () => {
      const request = createRequest([{ role: "user", content: "" }]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("");
      expect(result.modifications).toHaveLength(0);
    });

    it("removes all dangerous chars in one message", () => {
      const request = createRequest([
        {
          role: "user",
          content: "Start\u200B\u200CMiddle\u202E\uFEFFEnd\u2066Final",
        },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("StartMiddleEndFinal");
      expect(result.modifications[0].removedChars).toHaveLength(5);
    });

    it("correctly tracks position of removed characters", () => {
      const request = createRequest([
        { role: "user", content: "A\u200BB\u200CC" },
      ]);

      const result = sanitizeRequest(request);

      const removed = result.modifications[0].removedChars;
      expect(removed[0].position).toBe(1); // After 'A'
      expect(removed[1].position).toBe(3); // After 'B'
    });
  });

  describe("modifications log", () => {
    it("includes correct positions and codepoints", () => {
      const request = createRequest([
        { role: "user", content: "Test\u200B\u202EString" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.modifications[0].removedChars).toEqual([
        { char: "\u200B", codepoint: "U+200B", position: 4 },
        { char: "\u202E", codepoint: "U+202E", position: 5 },
      ]);
    });

    it("logs modifications only for changed messages", () => {
      const request = createRequest([
        { role: "user", content: "Unchanged" },
        { role: "user", content: "Changed\u200B" },
        { role: "user", content: "AlsoUnchanged" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.modifications).toHaveLength(1);
      expect(result.modifications[0].messageIndex).toBe(1);
    });

    it("preserves original and sanitized content in modifications", () => {
      const request = createRequest([
        { role: "user", content: "Original\u200BContent" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.modifications[0].original).toBe("Original\u200BContent");
      expect(result.modifications[0].sanitized).toBe("OriginalContent");
    });
  });

  describe("mixed scenarios", () => {
    it("handles dangerous + safe characters together", () => {
      const request = createRequest([
        { role: "user", content: "Safe\u200BDangerous\u202EMore🎉Safe" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("SafeDangerousMore🎉Safe");
    });

    it("handles multiple messages with different patterns", () => {
      const request = createRequest([
        { role: "user", content: "First\u200B" },
        { role: "assistant", content: "Second\u200B" },
        { role: "user", content: "Third\u202E" },
      ]);

      const result = sanitizeRequest(request);

      expect(result.sanitized.userMessages[0].content).toBe("First");
      expect(result.sanitized.userMessages[1].content).toBe("Second\u200B");
      expect(result.sanitized.userMessages[2].content).toBe("Third");
      expect(result.modifications).toHaveLength(2);
    });

    it("applies NFC normalization after removing dangerous chars", () => {
      // Decomposed form with dangerous character
      const request = createRequest([
        { role: "user", content: "caf\u00E9\u200B" }, // café + ZWS
      ]);

      const result = sanitizeRequest(request);

      const normalized = "caf\u00E9".normalize("NFC");
      expect(result.sanitized.userMessages[0].content).toBe(normalized);
    });
  });
});
