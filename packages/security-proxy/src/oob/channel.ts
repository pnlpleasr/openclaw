// ---------------------------------------------------------------------------
// OOB Confirmation Types
// ---------------------------------------------------------------------------

export type OobConfirmationRequest = {
  requestId: string;
  sessionId: string;
  toolName: string;
  arguments: Record<string, unknown>;
  lastUserMessage: string;
  timestamp: number;
};

export type OobConfirmationResult = {
  approved: boolean;
  respondedBy?: string;
  respondedAt?: number;
};

// ---------------------------------------------------------------------------
// OOB Channel Interface
// ---------------------------------------------------------------------------

export interface OobChannel {
  /** Send a confirmation request to the out-of-band channel. */
  sendConfirmation(request: OobConfirmationRequest): Promise<void>;

  /** Wait for a human response (or timeout). */
  waitForResponse(
    requestId: string,
    timeoutMs: number,
  ): Promise<OobConfirmationResult>;

  /** Clean up resources. */
  destroy(): void;
}
