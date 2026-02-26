import { createHmac } from "node:crypto";

export type HmacConfig = {
  secret: string;
  delimiter: string;
  registeredHashes?: string[];
};

export class HmacVerifier {
  private registeredHashes: Set<string>;
  private secret: string;
  private delimiter: string;

  constructor(config: HmacConfig) {
    this.secret = config.secret;
    this.delimiter = config.delimiter;
    this.registeredHashes = new Set(config.registeredHashes ?? []);
  }

  // Verify a system prompt against registered hashes
  verify(systemPrompt: string | undefined): { valid: boolean; reason?: string } {
    // If secret is empty, verification is disabled (dev mode)
    if (!this.secret) return { valid: true };
    // If no system prompt, fail
    if (!systemPrompt) return { valid: false, reason: "missing system prompt" };

    const prefix = this.extractPrefix(systemPrompt);
    const hash = this.computeHash(prefix);

    if (this.registeredHashes.has(hash)) return { valid: true };
    return { valid: false, reason: "system prompt HMAC mismatch" };
  }

  // Register a new hash (e.g., from admin API)
  registerHash(hash: string): void {
    this.registeredHashes.add(hash);
  }

  // Register a system prompt by computing its hash
  registerPrompt(systemPrompt: string): string {
    const prefix = this.extractPrefix(systemPrompt);
    const hash = this.computeHash(prefix);
    this.registeredHashes.add(hash);
    return hash;
  }

  // Compute HMAC-SHA256
  computeHash(text: string): string {
    return createHmac("sha256", this.secret).update(text).digest("hex");
  }

  // Extract the immutable prefix (before the delimiter)
  private extractPrefix(prompt: string): string {
    const idx = prompt.indexOf(this.delimiter);
    return idx === -1 ? prompt : prompt.slice(0, idx);
  }
}
