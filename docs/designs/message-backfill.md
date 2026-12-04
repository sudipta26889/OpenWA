# Message history backfill after an outage

Status: approved by the OpenWA lead on 2026-12-04, for implementation by openwa-dev.
Ticket: owner request, 2026-12-04: backfill the history gap left by an outage, including media, so MessageList
and the new media tools return those messages.

## Problem

While a session is down, nothing is stored. After it reconnects, only new events arrive. Production gap:
two sessions stored nothing from about 2026-12-02 18:06 UTC to 2026-12-04 07:54 UTC. The messages
still exist in WhatsApp: `MessageHistory` (live, not stored) shows them. Example: a 1:1 chat held 4 PDFs sent in the gap that `MessageList` did not have. OpenWA has no path that stores history it fetches.

## Decision

A new operator-only REST endpoint that copies missing messages from the engine into the messages table, with media.

`POST /api/sessions/:sessionId/messages/backfill`

- Guards: `@RequireRole(ApiKeyRole.OPERATOR)` and the messages write capability that matches existing writes.
  Not an MCP tool (YAGNI; the operator runs it once after an outage).
- Body (validated DTO): `since` (epoch ms, required), `until` (epoch ms, default now), `chatIds` (optional array,
  max 500), `includeMedia` (default true), `dryRun` (default false), `perChatLimit` (default 500, max 2000).
  Refuse a window longer than 31 days.
- Session must be READY (same error as other engine calls when not).

Algorithm, sequential (one chat at a time; ponytail: sequential keeps the engine and Chromium calm; parallelise
only if a backfill is ever too slow):

1. Chats: `chatIds` if given, else `engine.getChats()` filtered to chats whose last-message time is >= `since`.
2. Per chat: `engine.getChatHistory(chatId, perChatLimit, false)` (no media), keep messages with
   `since <= timestamp*1000 < until`.
3. Drop messages already stored: one query by `sessionId` + `waMessageId IN (...)` (using the same
   `storableWaMessageId` normalisation the live path uses).
4. Media for the remaining media-type messages: fetch it the way the live inbound path does (same per-file cap
   MEDIA_DOWNLOAD_MAX_BYTES; same `metadata.media` shape: mimetype, filename, data, sizeBytes, or the
   `omitted/sizeBytes` marker when over the cap). If the engine has no single-message download, call
   `getChatHistory(chatId, n, true)` with n just large enough to cover the window, and report how many came back
   `omitted` because of CHAT_HISTORY_MEDIA_BUDGET_BYTES.
5. Insert each missing row with the same mapping the live inbound path uses (reuse `message-row.mapper.ts`:
   `buildMessageMetadata`, `storableWaMessageId`, and the same direction/type/from/to/chatName rules), insert-or-ignore
   on the unique key (sessionId, waMessageId), so a re-run or a race with the live path cannot duplicate a row.
   `createdAt` is the insert time; `timestamp` is WhatsApp's. When archiving is on, hand the row to
   `ChatMediaArchiveService.archive()` as the live path does.
6. NO side effects: no webhooks, no `messages.received`/ingress events, no automation rules, no hooks/plugins, no
   WebSocket fan-out, no read receipts, no a2a-router traffic. A backfilled message is history, not news. This is a
   hard rule; a spec asserts the webhook/event/automation services are never called.
7. Answer: `{ chatsScanned, chatsWithGap, inserted, alreadyStored, mediaStored, mediaOmitted, errors: [{chatId,
message}] }`. A failing chat is recorded and skipped; the run continues.

Long runs: the request is synchronous. The operator can split by `chatIds` or a shorter window.

## Checks (definition of done)

1. Specs: inserts only the missing messages in the window; second run inserts 0; skips out-of-window messages;
   dryRun writes nothing; media lands in `metadata.media` with data; webhook/event/automation services never called;
   non-operator key refused; window > 31 days refused; one failing chat does not stop the others.
2. Production, after deploy: run it for both affected sessions with `since` just before the outage.
   Then `MessageList` on the example chat lists the 4 PDFs, `MediaGet` downloads each,
   and a second run reports `inserted: 0`. The a2a-router log shows no items for the backfilled messages.

## Changes after the Goldfish review (2026-12-04), these override the sections above

1. **Reuse the existing store path.** Insert through `MessageProjectorService.persistHistoryMessages(id, engine,
msgs)` (message-projector.service.ts ~3673, message-history-projector.ts). It already de-duplicates by
   `waMessageId` in 400-id chunks, inserts with orIgnore, applies the ephemeral and retention guards, sets
   `createdAt` to WhatsApp's time (so rows sort correctly in the chat panel), dispatches nothing, and keeps rows when
   the DB is down. Steps 3 and 5 of the algorithm collapse into this call. Its `message:persisted` plugin hook for
   revoked rows is accepted (plugin indexes only; no webhooks or automation). No archive() call: MediaGet serves the
   inline copy (ponytail: add archiving of backfilled rows if inline storage ever becomes a problem).
2. **Media budget spent on the window only.** Pass 1: `getChatHistory(chatId, perChatLimit, false)` to find the
   index k of the first in-window message. Pass 2: `getChatHistory(chatId, len - k, true, inboundMediaMaxBytes())`, so
   `CHAT_HISTORY_MEDIA_BUDGET_BYTES` (25 MiB per call) is spent only on in-window messages. Keep only in-window
   messages from pass 2. Report `mediaOmitted` (rows stored with an `omitted` marker). Ponytail: a chat with over
   25 MiB of in-window media gets markers for the newest ones; add a per-message download when that matters.
3. **Canonical chat ids.** With `chatIds` omitted, use the ids `getChats()` returns. With `chatIds` given, resolve
   each to the id WhatsApp Web holds the chat under (`chatOfPage` / the same resolution `getChatHistory` callers
   use, src/engine/identity/wa-id.ts) and stamp that on the messages. Spec: an `@c.us` input for a chat held as
   `@lid` stores rows under the `@lid` id.
4. **Dedup across id forms.** Before persisting, drop messages whose stored row exists under another JID form of
   the same chat (reuse `resolveJidCandidates` + the matching `nameDeletedByStoredId` uses, message.service.ts
   ~797-838). Spec with a lid/phone pair.
5. **Guards.** `@RequireRole(ApiKeyRole.OPERATOR)` + `@Capability(ApiKeyCapability.MESSAGES_READ)` (it reads
   WhatsApp, it writes only our own store). No `@ChatScoped`, so chat-restricted keys are refused; pin it in
   `MUST_STAY_UNMARKED` in chat-scope-coverage.spec.ts.
6. **Silent gaps reported.** Response adds `truncated: string[]`: chats where pass 1 returned `perChatLimit`
   messages and the oldest is still at or after `since` (the start of the gap may be missing; rerun with a larger
   perChatLimit). Baileys (getChatHistory unsupported) answers 501 like `MessageHistory` does.
   `ChatSummary.timestamp` unit: check whatsapp-engine.interface.ts ~637 and convert to ms explicitly, with a spec.
   `chatName`: whatever `persistHistoryMessages` stores (the history rule), not the live rule.
7. **What can be deferred.** Only a message of a media type (`MEDIA_MESSAGE_TYPES`) that came back without data, is
   not over the per-file cap and was read with downloads on; every other message is stored, with its marker if any.
