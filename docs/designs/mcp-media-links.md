# MCP media download: MediaGet and MediaGetChunk

Status: approved by the OpenWA lead on 2026-12-04, for implementation by openwa-dev.
Ticket: owner request, 2026-12-04: let the Claude MCP client fetch WhatsApp files.

## Problem

A Claude MCP client cannot get WhatsApp files out of OpenWA:

- `MessageList` with `inlineMedia: true` puts base64 into the tool result. The client cuts a tool result at
  about 100 KB, so any image over about 75 KB and every real PDF arrives truncated and useless.
- The REST route `GET /api/sessions/:sessionId/messages/:chatId/:messageId/media` already serves the bytes
  (archive file first, else the inline copy on the row). It needs an API key in a header, which a claude.ai
  connector cannot pass to `curl`.

## Decision

Two new read-tier MCP tools and one public route. Nothing existing changes behaviour.

### Tool `MediaGet`

Input: `sessionId` (required), `chatId` (required), `messageId` (required).

- `messageId` is either the row id (UUID, the `id` MessageList returns) or the WhatsApp id (`waMessageId`).
  Look the row up inside `sessionId` and `chatId` (same JID-candidate matching as `getChatMedia`) and use
  the row's `waMessageId` from then on.
- `chatId` is required so the existing chat fence applies unchanged: `chatScope: ['chatId']`.
- Returns `{ filename, mimetype, sizeBytes, url, expiresAt }`.
  - `filename` from `metadata.media.filename`, else `<messageId>.<ext from mimetype>` (reuse `extFromMimetype`).
  - `sizeBytes`: the real byte count of what the link serves (file size, or decoded inline length).
  - `url = <BASE_URL>/api/media-links/<token>`; `expiresAt` ISO time, 1 hour after minting.
- Errors: 404-style tool error when the row has no servable media (same cases `getChatMedia` 404s on).

### Tool `MediaGetChunk`

Input: `sessionId`, `chatId`, `messageId` (as above), `offset` (int >= 0, default 0), `length` (int 1..61440,
default 61440).

Returns `{ filename, mimetype, totalBytes, offset, length, eof, data }`, `data` = base64 of the byte slice.
61440 bytes encode to 81920 base64 chars, which stays under the 100 000-byte `MCP_MAX_RESULT_BYTES` cap with
the JSON and untrusted-content wrapper. An offset at or past the end returns `length: 0, eof: true, data: ""`.

### Public route `GET /api/media-links/:token`

- `@Public()` (no API key) and rate limited like other public routes.
- Token: `base64url(JSON {s: sessionId, c: chatId, m: waMessageId, e: expiryEpochSeconds}) + "." +
base64url(HMAC-SHA256(key, payloadPart))`. Verify with `timingSafeEqual`; reject a bad signature, a malformed
  token or an expired one with 404 (one answer for all, so the route reveals nothing).
- Key: env `MEDIA_LINK_SECRET` when set (at least 32 chars); otherwise 32 random bytes at boot.
  ponytail: a random per-process key means links die on restart and do not work across nodes; set
  MEDIA_LINK_SECRET on a multi-node deployment.
- On success: `messageService.getChatMedia(s, c, m)` and answer with `storedFileAttachment`, plus
  `Content-Disposition: attachment; filename*=UTF-8''<encoded filename>` and `Cache-Control: private, no-store`.
- A token does not re-check the API key that minted it. A link is a bearer credential for one file for one
  hour; revoking the key does not revoke links already minted. Accepted for this deployment.

### Configuration

- `BASE_URL` is the public origin used in links (already exists; set it in both stack overrides).
- `MEDIA_LINK_TTL_SECONDS` is not added: 3600 is a constant. Add a knob when someone needs another value.

## Out of scope

- Backfilling `mediaPath` for old rows: both tools fall back to the inline copy, so old rows work as is.
  Turning on `CHAT_MEDIA_ARCHIVE_ENABLED` makes new media land in the file store (prod: existing MinIO via
  S3; SSS: local volume).
- Media the gateway never stored (over the inbound cap, or a URL-based send): the tools return not-found.

## Checks (definition of done)

1. Unit specs: token round trip; tampered payload, tampered signature, expired token and garbage all 404;
   MediaGet resolves by row id and by waMessageId; MediaGetChunk slices at start, middle, end and past-end;
   the `length` cap of 61440 is enforced by the schema.
2. `chat-scope-invariant.spec.ts`, `tool-input-caps.spec.ts`, `tool-output-sanitisation.spec.ts` and the
   MCP docs spec stay green with the two new tools.
3. Production: `MediaGet` on a stored ~190 KB JPEG gives a URL that
   `curl -fsS` downloads to a 192 KB JPEG whose bytes match; the same for an ~11.7 MB PDF;
   `MediaGetChunk` slices reassemble to the same SHA-256.

## Changes after the Goldfish review (2026-12-04), these override the sections above

1. **Chunk reads are ranged.** Add an optional `{ start, end }` byte range to `StorageService.openFile`
   (fs `createReadStream({start,end})`; S3 `GetObject` with `Range: bytes=start-end`). MediaGetChunk reads only
   its slice from an archived file. For an inline-only row it decodes the row's base64 and slices
   (ponytail: whole decode per call; ceiling is the inbound cap, fine for a fallback). MediaGetChunk is the
   fallback for small files; MediaGet's link is the path for large ones. Production check 3 chunks the JPEG only.
2. **Result size is bounded.** MediaGetChunk returns no `filename`. A spec builds the worst case (61440 bytes,
   longest ids the schema allows, the untrusted-content wrapper) and asserts the serialized result is
   <= 100000 bytes.
3. **MediaGet holds no stream.** `sizeBytes` comes from the row (`metadata.media.sizeBytes`, or the decoded
   inline length, or the archive file's stat) and may be `null`. Any stream opened only to learn a size is
   destroyed at once.
4. **Token verify never throws.** Split on `.`, check the signature length before `timingSafeEqual`,
   verify the signature before `JSON.parse`, require `e` to be an integer, and wrap the whole decode in one
   try/catch so every bad token is a 404.
5. **UUID-safe lookup.** Query `id` only when `messageId` matches a UUID regex; otherwise query `waMessageId`.
   Always constrain by `sessionId` and `chatId: In(resolveJidCandidates(chatId))`.
6. **Content-Disposition is set after `storedFileAttachment`** (it writes a bare `attachment`):
   `attachment; filename="<ascii fallback, no quotes/backslash/control chars>"; filename*=UTF-8''<RFC 5987
encoding, also escaping '()*>`.
7. **Tokens stay out of logs.** The gateway (`ops/mcp-oauth-gateway/gateway.mjs`) logs `req.url` on upstream
   errors: log `/api/media-links/<redacted>` instead, with a gateway test. The API's own request logging gets
   the same redaction if it logs paths. The payload is signed, not encrypted: it shows the chatId.
8. **MediaGet refuses when `BASE_URL` is unset** (tool error naming BASE_URL) instead of minting a localhost link.
9. The public route is pinned in `chat-scope-coverage.spec.ts` (MUST_STAY_UNMARKED) as a deliberate decision,
   and the MessageList description stops saying inline base64 is "the only way to the bytes over MCP"; it points
   to MediaGet instead (description text only, no behaviour change).
10. Known limit: a claude.ai web chat may refuse to fetch a URL that came from a tool result. The link is for
    clients that can run `curl` (Claude Code, code execution). MediaGetChunk covers the rest for small files.

## Production check added 2026-12-04

4. Fetch one MediaGet link from a claude.ai chat (owner, via GuardianAI) as well as with curl from Claude Code.
   Record whether claude.ai opens a tool-supplied URL; if it does not, the report says large files need Claude
   Code or code execution there.
