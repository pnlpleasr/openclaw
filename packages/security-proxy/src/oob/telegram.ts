import { Bot, InlineKeyboard } from "grammy";
import type {
  OobChannel,
  OobConfirmationRequest,
  OobConfirmationResult,
} from "./channel.js";

// ---------------------------------------------------------------------------
// TelegramOobChannel
// ---------------------------------------------------------------------------

export class TelegramOobChannel implements OobChannel {
  private bot: Bot;
  private chatId: string;
  private pendingRequests = new Map<
    string,
    { resolve: (result: OobConfirmationResult) => void }
  >();

  constructor(config: { botToken: string; chatId: string }) {
    this.bot = new Bot(config.botToken);
    this.chatId = config.chatId;

    // Register callback query handler for approve/deny buttons
    this.bot.callbackQuery(/^oob:(approve|deny):(.+)$/, async (ctx) => {
      const match = ctx.match;
      if (!match) return;

      const action = match[1];
      const requestId = match[2];
      const pending = this.pendingRequests.get(requestId);

      if (pending) {
        pending.resolve({
          approved: action === "approve",
          respondedBy: ctx.from?.username,
          respondedAt: Date.now(),
        });
        this.pendingRequests.delete(requestId);

        await ctx.editMessageText(
          `${action === "approve" ? "APPROVED" : "DENIED"} by @${ctx.from?.username}`,
        );
      }

      await ctx.answerCallbackQuery();
    });
  }

  async sendConfirmation(request: OobConfirmationRequest): Promise<void> {
    const keyboard = new InlineKeyboard()
      .text("Approve", `oob:approve:${request.requestId}`)
      .text("Deny", `oob:deny:${request.requestId}`);

    const argsPreview = JSON.stringify(request.arguments).slice(0, 200);
    const contextPreview = request.lastUserMessage.slice(0, 200);

    const message = [
      `**OOB Confirmation Required**`,
      `Tool: \`${request.toolName}\``,
      `Session: \`${request.sessionId}\``,
      `Args: \`${argsPreview}\``,
      `Context: ${contextPreview}`,
    ].join("\n");

    await this.bot.api.sendMessage(this.chatId, message, {
      parse_mode: "Markdown",
      reply_markup: keyboard,
    });
  }

  async waitForResponse(
    requestId: string,
    timeoutMs: number,
  ): Promise<OobConfirmationResult> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingRequests.delete(requestId);
        resolve({ approved: false });
      }, timeoutMs);

      this.pendingRequests.set(requestId, {
        resolve: (result) => {
          clearTimeout(timer);
          resolve(result);
        },
      });
    });
  }

  async start(): Promise<void> {
    // Start long-polling (non-blocking)
    this.bot.start();
  }

  destroy(): void {
    this.bot.stop();
    // Resolve all pending requests as denied
    for (const [id, pending] of this.pendingRequests) {
      pending.resolve({ approved: false });
      this.pendingRequests.delete(id);
    }
  }
}
