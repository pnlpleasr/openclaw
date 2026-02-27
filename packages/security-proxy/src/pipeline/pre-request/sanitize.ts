import type { NormalizedRequest } from "../../providers/types.js";

export type SanitizeResult = {
  sanitized: NormalizedRequest;
  modifications: Array<{
    messageIndex: number;
    original: string;
    sanitized: string;
    removedChars: Array<{ char: string; codepoint: string; position: number }>;
  }>;
};

// Characters to strip (dangerous unicode ranges):
// - Zero-width chars: ZWS, ZWNJ, ZWJ, LRM, RLM
// - BOM / zero-width no-break space
// - Bidi embedding/override: LRE, RLE, PDF, LRO, RLO
// - Bidi isolate: LRI, RLI, FSI, PDI
// - Unicode tag characters
const DANGEROUS_RANGES: Array<[number, number]> = [
  [0x200B, 0x200F], // Zero-width chars (ZWS, ZWNJ, ZWJ, LRM, RLM)
  [0xFEFF, 0xFEFF], // BOM / zero-width no-break space
  [0x202A, 0x202E], // Bidi embedding/override (LRE, RLE, PDF, LRO, RLO)
  [0x2066, 0x2069], // Bidi isolate (LRI, RLI, FSI, PDI)
  [0xE0001, 0xE007F], // Unicode tag characters
];

export function sanitizeRequest(request: NormalizedRequest): SanitizeResult {
  const modifications = [];

  // Only sanitize user-role messages
  const sanitizedMessages = request.userMessages.map((msg, index) => {
    if (msg.role !== "user") return msg;

    const { text, removed } = stripDangerousChars(msg.content);
    const normalized = text.normalize("NFC");

    if (removed.length > 0 || normalized !== text) {
      modifications.push({
        messageIndex: index,
        original: msg.content,
        sanitized: normalized,
        removedChars: removed,
      });
    }

    return { ...msg, content: normalized };
  });

  return {
    sanitized: { ...request, userMessages: sanitizedMessages },
    modifications,
  };
}

export function stripDangerousChars(text: string): {
  text: string;
  removed: Array<{ char: string; codepoint: string; position: number }>;
} {
  const removed = [];
  let result = "";
  // Iterate over code points (not code units) to handle supplementary planes
  let position = 0;
  for (const char of text) {
    const cp = char.codePointAt(0)!;
    if (isDangerous(cp)) {
      removed.push({
        char,
        codepoint: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`,
        position,
      });
    } else {
      result += char;
    }
    position++;
  }
  return { text: result, removed };
}

function isDangerous(codepoint: number): boolean {
  return DANGEROUS_RANGES.some(([lo, hi]) => codepoint >= lo && codepoint <= hi);
}
