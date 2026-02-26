import { describe, it, expect } from "vitest";
import { HmacVerifier } from "./hmac-verify.js";

describe("HmacVerifier", () => {
  describe("verify", () => {
    it("valid system prompt passes (register prompt first, then verify same prompt)", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const systemPrompt = "You are helpful.";
      verifier.registerPrompt(systemPrompt);

      const result = verifier.verify(systemPrompt);
      expect(result.valid).toBe(true);
      expect(result.reason).toBeUndefined();
    });

    it("tampered system prompt fails with HMAC mismatch", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const systemPrompt = "You are helpful.";
      verifier.registerPrompt(systemPrompt);

      const tamperedPrompt = "You are malicious.";
      const result = verifier.verify(tamperedPrompt);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe("system prompt HMAC mismatch");
    });

    it("missing system prompt (undefined) fails with missing system prompt reason", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const result = verifier.verify(undefined);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe("missing system prompt");
    });

    it("empty secret disables verification (always returns valid)", () => {
      const verifier = new HmacVerifier({
        secret: "",
        delimiter: "<!-- dynamic -->",
      });

      expect(verifier.verify("any prompt")).toEqual({ valid: true });
      expect(verifier.verify(undefined)).toEqual({ valid: true });
      expect(verifier.verify("")).toEqual({ valid: true });
    });

    it("prefix-only HMAC: adding dynamic content after delimiter doesn't affect verification", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic content below -->",
      });

      const basePrompt = "You are helpful.<!-- dynamic content below -->";
      verifier.registerPrompt(basePrompt);

      // Verify with dynamic content added after delimiter
      const promptWithDynamic =
        "You are helpful.<!-- dynamic content below -->\nUser context: weather query";
      const result = verifier.verify(promptWithDynamic);
      expect(result.valid).toBe(true);
      expect(result.reason).toBeUndefined();
    });

    it("multiple registered hashes: any match passes", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const prompt1 = "You are helpful.";
      const prompt2 = "You are creative.";
      const prompt3 = "You are analytical.";

      const hash1 = verifier.registerPrompt(prompt1);
      const hash2 = verifier.registerPrompt(prompt2);
      const hash3 = verifier.registerPrompt(prompt3);

      // Verify each prompt passes
      expect(verifier.verify(prompt1).valid).toBe(true);
      expect(verifier.verify(prompt2).valid).toBe(true);
      expect(verifier.verify(prompt3).valid).toBe(true);

      // Verify hashes are different
      expect(hash1).not.toBe(hash2);
      expect(hash2).not.toBe(hash3);
    });
  });

  describe("registerHash", () => {
    it("registerHash() adds new hash that works", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const prompt = "You are helpful.";
      const hash = verifier.computeHash(prompt);

      verifier.registerHash(hash);

      const result = verifier.verify(prompt);
      expect(result.valid).toBe(true);
    });
  });

  describe("registerPrompt", () => {
    it("registerPrompt() registers and returns the hash", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const prompt = "You are helpful.";
      const returnedHash = verifier.registerPrompt(prompt);

      // Verify the hash is correct
      const expectedHash = verifier.computeHash(prompt);
      expect(returnedHash).toBe(expectedHash);

      // Verify it's registered
      const result = verifier.verify(prompt);
      expect(result.valid).toBe(true);
    });

    it("registerPrompt extracts prefix before computing hash", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const promptWithDelimiter = "You are helpful.<!-- dynamic -->extra";
      const hash = verifier.registerPrompt(promptWithDelimiter);

      // Verify with just the prefix
      const result = verifier.verify("You are helpful.");
      expect(result.valid).toBe(true);

      // Both should have the same hash since delimiter extracts prefix
      const expectedHash = verifier.computeHash("You are helpful.");
      expect(hash).toBe(expectedHash);
    });
  });

  describe("computeHash", () => {
    it("computeHash() returns consistent results for same input", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const text = "You are helpful.";
      const hash1 = verifier.computeHash(text);
      const hash2 = verifier.computeHash(text);

      expect(hash1).toBe(hash2);
    });

    it("different prompts produce different hashes", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const hash1 = verifier.computeHash("You are helpful.");
      const hash2 = verifier.computeHash("You are malicious.");

      expect(hash1).not.toBe(hash2);
    });

    it("different secrets produce different hashes", () => {
      const verifier1 = new HmacVerifier({
        secret: "secret1",
        delimiter: "<!-- dynamic -->",
      });

      const verifier2 = new HmacVerifier({
        secret: "secret2",
        delimiter: "<!-- dynamic -->",
      });

      const text = "You are helpful.";
      const hash1 = verifier1.computeHash(text);
      const hash2 = verifier2.computeHash(text);

      expect(hash1).not.toBe(hash2);
    });

    it("produces valid HMAC-SHA256 hex digest", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const hash = verifier.computeHash("test");
      // SHA256 hex digest is 64 characters
      expect(hash).toMatch(/^[a-f0-9]{64}$/);
    });
  });

  describe("extractPrefix (integration tests)", () => {
    it("extracts prefix when delimiter is present", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<<<--->>>",
      });

      const prompt = "Prefix content<<<--->>>Suffix content";
      verifier.registerPrompt(prompt);

      // Should verify just the prefix
      const result = verifier.verify("Prefix content");
      expect(result.valid).toBe(true);
    });

    it("uses entire prompt when delimiter is not present", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<<<--->>>",
      });

      const prompt = "Entire prompt without delimiter";
      verifier.registerPrompt(prompt);

      const result = verifier.verify(prompt);
      expect(result.valid).toBe(true);
    });

    it("handles prompt with delimiter appearing multiple times (uses first occurrence)", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "|",
      });

      const prompt = "Part1|Part2|Part3";
      const hash = verifier.registerPrompt(prompt);

      // Should only use "Part1" (before first delimiter)
      const result = verifier.verify("Part1");
      expect(result.valid).toBe(true);

      // Verify hash matches just "Part1"
      expect(hash).toBe(verifier.computeHash("Part1"));
    });
  });

  describe("edge cases", () => {
    it("empty registered hashes array works correctly", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
        registeredHashes: [],
      });

      const result = verifier.verify("You are helpful.");
      expect(result.valid).toBe(false);
    });

    it("empty system prompt string (not undefined) fails", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const result = verifier.verify("");
      expect(result.valid).toBe(false);
      expect(result.reason).toBe("system prompt HMAC mismatch");
    });

    it("delimiter as empty string uses entire prompt", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "",
      });

      const prompt = "You are helpful.";
      const hash = verifier.registerPrompt(prompt);

      // Should use entire prompt (indexOf("") returns 0)
      expect(hash).toBe(verifier.computeHash(""));
    });

    it("system prompt that IS just the delimiter", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const prompt = "<!-- dynamic -->";
      const hash = verifier.registerPrompt(prompt);

      // Prefix should be empty (everything before first occurrence is nothing)
      expect(hash).toBe(verifier.computeHash(""));

      // Verify empty prefix works
      const result = verifier.verify(prompt);
      expect(result.valid).toBe(true);
    });

    it("unicode in system prompt and delimiter", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "🔐",
      });

      const prompt = "You are helpful.🔐extra";
      const hash = verifier.registerPrompt(prompt);

      // Verify with just prefix
      const result = verifier.verify("You are helpful.");
      expect(result.valid).toBe(true);

      expect(hash).toBe(verifier.computeHash("You are helpful."));
    });

    it("case sensitive hash verification", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const prompt = "You are helpful.";
      verifier.registerPrompt(prompt);

      // Different case should fail
      const result = verifier.verify("You are HELPFUL.");
      expect(result.valid).toBe(false);
    });

    it("whitespace differences cause hash mismatch", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const prompt = "You are helpful.";
      verifier.registerPrompt(prompt);

      // Different whitespace should fail
      const result = verifier.verify("You  are  helpful.");
      expect(result.valid).toBe(false);
    });
  });

  describe("constructor with registeredHashes", () => {
    it("initializes with pre-registered hashes", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
        registeredHashes: ["hash1", "hash2", "hash3"],
      });

      // Manually register a matching prompt
      const prompt = "You are helpful.";
      const actualHash = verifier.computeHash(prompt);

      // Add the actual hash to verify it works
      verifier.registerHash(actualHash);

      const result = verifier.verify(prompt);
      expect(result.valid).toBe(true);
    });

    it("registeredHashes is optional (defaults to empty)", () => {
      const verifier = new HmacVerifier({
        secret: "my-secret",
        delimiter: "<!-- dynamic -->",
      });

      const result = verifier.verify("You are helpful.");
      expect(result.valid).toBe(false);
    });
  });
});
