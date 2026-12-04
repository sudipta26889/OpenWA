/**
 * Copy the messages a session missed while it was down from the engine into the messages table, with media
 * (docs/designs/message-backfill.md). A backfilled message is history, not news: the only write path is the history
 * sync's, which dispatches no webhook, event or automation.
 */
import { BadRequestException, Injectable, NotImplementedException } from '@nestjs/common';
import { EngineNotReadyError } from '../../common/errors/engine-not-ready.error';
import { createLogger } from '../../common/services/logger.service';
import { inboundMediaMaxBytes, isMediaDownloadEnabled } from '../../engine/adapters/inbound-media-cap';
import { EngineRegistry } from '../../engine/engine-registry.service';
import { chatOfPage } from '../../engine/identity/wa-id';
import {
  EngineStatus,
  type IncomingMessage,
  type IWhatsAppEngine,
} from '../../engine/interfaces/whatsapp-engine.interface';
import { MessageProjector } from '../session/message-projector.service';
import { MEDIA_MESSAGE_TYPES } from '../session/message-row.mapper';
import { BACKFILL_PER_CHAT_DEFAULT, type BackfillMessagesDto } from './dto/backfill-messages.dto';
import { MessageService } from './message.service';

const MAX_WINDOW_MS = 31 * 24 * 60 * 60 * 1000;
const ERROR_MAX_CHARS = 500;
const DEFERRED_IDS_PER_CHAT = 50;
/** A chat whose history reads no status posts: asked of an engine only to learn whether it reads history at all. */
const STATUS_CHAT = 'status@broadcast';

export interface BackfillResult {
  chatsScanned: number;
  /** Chats that had at least one message of the window not stored. */
  chatsWithGap: number;
  /** Messages of the window found not stored. On a dry run this is what a real run would try to insert. */
  missing: number;
  inserted: number;
  alreadyStored: number;
  /** Of the inserted rows, those carrying their media, and those carrying only the omitted marker. */
  mediaStored: number;
  mediaOmitted: number;
  /** Media messages left unstored, so that a later run can still fetch their media. */
  deferred: number;
  /** Per chat: the time of its oldest deferred message, epoch ms, and the first ids. */
  deferredIds: Array<{ chatId: string; since: number; ids: string[] }>;
  /** Chats whose newest `perChatLimit` messages may not reach back to `since`: run again with a larger limit. */
  truncated: string[];
  errors: Array<{ chatId: string; message: string }>;
}

interface Run {
  sessionId: string;
  engine: IWhatsAppEngine;
  since: number;
  until: number;
  limit: number;
  includeMedia: boolean;
  dryRun: boolean;
  result: BackfillResult;
}

/**
 * Whether a media message came back without media that another read could bring. The engine marks media the history
 * budget cut, a failed or timed-out download and an over-cap file alike ({ omitted, sizeBytes }), so only the size and
 * the download switch tell what no retry can change; everything else of a media type is taken as fetchable. Another
 * type is never deferred: a marker on one (an unknown template, say) would keep it out on every run.
 */
function mediaStillToFetch(message: IncomingMessage): boolean {
  const { media, type } = message;
  if (media?.data || !MEDIA_MESSAGE_TYPES.has(type)) return false;
  return isMediaDownloadEnabled() && !((media?.sizeBytes ?? 0) > inboundMediaMaxBytes());
}

@Injectable()
export class MessageBackfillService {
  private readonly logger = createLogger('MessageBackfillService');

  constructor(
    private readonly engines: EngineRegistry,
    private readonly messageService: MessageService,
    private readonly projector: MessageProjector,
  ) {}

  async backfill(sessionId: string, dto: BackfillMessagesDto): Promise<BackfillResult> {
    const { since, until = Date.now() } = dto;
    if (since >= until) throw new BadRequestException('since must be earlier than the exclusive until boundary');
    if (until - since > MAX_WINDOW_MS) throw new BadRequestException('The window must not be longer than 31 days');

    const engine = this.engines.require(
      sessionId,
      () => new BadRequestException(`Session '${sessionId}' is not active. Start the session first.`),
    );
    if (engine.getStatus() !== EngineStatus.READY) throw new EngineNotReadyError();

    const run: Run = {
      sessionId,
      engine,
      since,
      until,
      limit: dto.perChatLimit ?? BACKFILL_PER_CHAT_DEFAULT,
      includeMedia: dto.includeMedia ?? true,
      dryRun: dto.dryRun ?? false,
      result: {
        chatsScanned: 0,
        chatsWithGap: 0,
        missing: 0,
        inserted: 0,
        alreadyStored: 0,
        mediaStored: 0,
        mediaOmitted: 0,
        deferred: 0,
        deferredIds: [],
        truncated: [],
        errors: [],
      },
    };

    const chatIds = dto.chatIds
      ? [...new Set(dto.chatIds)]
      : (await engine.getChats())
          // ChatSummary.timestamp is WhatsApp's, in seconds.
          .filter(chat => chat.timestamp * 1000 >= since && chat.id !== STATUS_CHAT)
          .map(chat => chat.id);
    // With no chat to read, an engine without history (501) would otherwise answer as if nothing were missing.
    if (chatIds.length === 0) await engine.getChatHistory(STATUS_CHAT, 1, false);

    // ponytail: one chat at a time keeps the engine and Chromium calm; parallelise only if a run is ever too slow.
    for (const chatId of chatIds) {
      try {
        await this.backfillChat(run, chatId);
      } catch (error) {
        // The engine cannot read history at all: the same 501 for every chat.
        if (error instanceof NotImplementedException) throw error;
        const message = (error instanceof Error ? error.message : String(error)).slice(0, ERROR_MAX_CHARS);
        run.result.errors.push({ chatId, message });
      }
      run.result.chatsScanned++;
    }

    this.logger.log('Backfilled message history', {
      sessionId,
      chatsScanned: run.result.chatsScanned,
      inserted: run.result.inserted,
      deferred: run.result.deferred,
      errors: run.result.errors.length,
      action: 'history_backfilled',
    });
    return run.result;
  }

  private async backfillChat(run: Run, chatId: string): Promise<void> {
    const { engine, sessionId, since, until, limit, result } = run;
    const inWindow = (m: IncomingMessage): boolean => m.timestamp * 1000 >= since && m.timestamp * 1000 < until;

    // Without media first, to find where the window starts. Oldest first.
    const page = await engine.getChatHistory(chatId, limit, false);
    // A person's chat asked for by phone number can be held under the lid: rows go under the id WhatsApp holds.
    const heldId = chatOfPage(page) ?? chatId;
    if (page.length >= limit && page[0].timestamp * 1000 >= since) result.truncated.push(heldId);
    const first = page.findIndex(inWindow);
    if (first < 0) return;

    // What the history store would keep (see persistHistoryMessages).
    const wanted = page.slice(first).filter(m => inWindow(m) && m.id && !m.isStatusBroadcast && m.from && m.to);
    const stored = await this.messageService.storedHistoryEntries(sessionId, chatId, page, wanted);
    const missing = wanted.filter(m => !stored.has(m));
    result.alreadyStored += wanted.length - missing.length;
    if (missing.length === 0) return;
    result.chatsWithGap++;
    result.missing += missing.length;
    if (run.dryRun) return;

    const withMedia = run.includeMedia
      ? await this.readWithMedia(run, chatId, missing, page.length - first)
      : new Map<string, IncomingMessage>();
    // Only what the first read saw is stored: a message that arrived since then is the live path's to announce.
    let rows = missing.map(m => ({ ...(withMedia.get(m.id) ?? m), chatId: heldId }));
    if (run.includeMedia) {
      // A stored row is never fetched again, so a message whose media a later run could still get is left out.
      const deferred = rows.filter(mediaStillToFetch);
      if (deferred.length > 0) {
        rows = rows.filter(m => !deferred.includes(m));
        result.deferred += deferred.length;
        result.deferredIds.push({
          chatId: heldId,
          since: deferred[0].timestamp * 1000,
          ids: deferred.slice(0, DEFERRED_IDS_PER_CHAT).map(m => m.id),
        });
      }
    }
    await this.projector.persistHistoryMessages(sessionId, engine, rows);

    // The store applies its own guards (retention, disappearing messages), so count what is there now.
    const inserted = await this.messageService.storedHistoryEntries(sessionId, chatId, page, rows);
    result.inserted += inserted.size;
    for (const m of inserted) {
      if (m.type === 'revoked') continue;
      if (m.media?.data) result.mediaStored++;
      else if (m.media || MEDIA_MESSAGE_TYPES.has(m.type)) result.mediaOmitted++;
    }
  }

  /**
   * The missing messages with their media. The engine downloads for the newest `count` messages, so its media budget
   * is spent from the window's start on. It drops notices after counting them, and newer messages may have arrived,
   * so a page that lacks some of the window is read again, further back.
   */
  private async readWithMedia(
    run: Run,
    chatId: string,
    missing: IncomingMessage[],
    count: number,
  ): Promise<Map<string, IncomingMessage>> {
    const ids = new Set(missing.map(m => m.id));
    const found = new Map<string, IncomingMessage>();
    for (let size = count; ; size = Math.min(run.limit, size * 2)) {
      // ponytail: a chat with more media in the window than one pass's budget has its newest ones deferred;
      // add a per-message download when that matters.
      for (const m of await run.engine.getChatHistory(chatId, size, true)) {
        if (ids.has(m.id) && !found.get(m.id)?.media?.data) found.set(m.id, m);
      }
      if (found.size === ids.size || size >= run.limit) return found;
    }
  }
}
