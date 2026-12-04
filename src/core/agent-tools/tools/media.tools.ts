import { NotImplementedException } from '@nestjs/common';
import { z } from 'zod';
import type { MediaLinkService } from '../../../modules/message/media-link';
import { MESSAGE_REFERENCE_MAX_LENGTH } from '../../../modules/message/message-window';
import type { MessageService } from '../../../modules/message/message.service';
import { chatIdSchema } from '../chat-id-schema';
import { defineTool, sessionIdSchema, type AnyToolDescriptor } from '../tool-descriptor';

/** 61440 bytes are 81920 base64 characters, which leaves room under the 100000-byte MCP result cap. */
const CHUNK_MAX_BYTES = 61_440;
/** The mimetype is the sender's text, so it is cut to keep a chunk result under that cap. */
const CHUNK_MIMETYPE_MAX_CHARS = 255;

const mediaMessage = {
  sessionId: sessionIdSchema,
  chatId: chatIdSchema.describe('Chat JID containing the message'),
  messageId: z
    .string()
    .min(1)
    .max(MESSAGE_REFERENCE_MAX_LENGTH)
    .describe('The `id` MessageList returns for the message, or its WhatsApp message id (waMessageId).'),
};

export function mediaTools(message: MessageService, links?: MediaLinkService): AnyToolDescriptor[] {
  return [
    defineTool({
      name: 'MediaGet',
      chatScope: ['chatId'],
      description:
        'Get a download link for the stored media of a message (image, video, audio, document, sticker). Answers ' +
        '{ filename, mimetype, sizeBytes, url, expiresAt }. The url needs no API key and works for one hour: fetch ' +
        'it with curl or code execution. This is the way to get large files. If you cannot fetch URLs, use ' +
        'MediaGetChunk for a small file.',
      tier: 'read',
      sessionScoped: true,
      returnsUntrustedContent: true,
      inputSchema: z.object(mediaMessage),
      handler: async ({ sessionId, chatId, messageId }) => {
        const baseUrl = process.env.BASE_URL?.trim().replace(/\/+$/, '');
        if (!baseUrl || !links) {
          throw new NotImplementedException(
            'Media links are not available: BASE_URL, the public origin of this gateway, is not set. ' +
              'MediaGetChunk still reads the file.',
          );
        }
        const { waMessageId, filename, mimetype, sizeBytes } = await message.findMediaMessage(
          sessionId,
          chatId,
          messageId,
        );
        // Opened to answer 404 now when there is nothing to serve, and to learn a size the row lacks.
        const { stream, size } = await message.getChatMedia(sessionId, chatId, waMessageId);
        stream.destroy();
        const { token, expiresAt } = links.mint(sessionId, chatId, waMessageId);
        return {
          filename,
          mimetype,
          sizeBytes: sizeBytes ?? size ?? null,
          url: `${baseUrl}/api/media-links/${token}`,
          expiresAt,
        };
      },
    }),
    defineTool({
      name: 'MediaGetChunk',
      chatScope: ['chatId'],
      description:
        'Read the stored media of a message as base64, one slice at a time. Answers ' +
        '{ mimetype, totalBytes, offset, length, eof, data }. Ask again with offset = offset + length until eof, ' +
        'then decode each data on its own and join the bytes. For small files; use MediaGet for large ones.',
      tier: 'read',
      sessionScoped: true,
      returnsUntrustedContent: true,
      inputSchema: z.object({
        ...mediaMessage,
        offset: z
          .number()
          .int()
          .min(0)
          .max(Number.MAX_SAFE_INTEGER)
          .optional()
          .describe('First byte to read. Default 0'),
        length: z
          .number()
          .int()
          .min(1)
          .max(CHUNK_MAX_BYTES)
          .optional()
          .describe(`Bytes to read, at most and by default ${CHUNK_MAX_BYTES}`),
      }),
      handler: async ({ sessionId, chatId, messageId, offset = 0, length = CHUNK_MAX_BYTES }) => {
        const found = await message.findMediaMessage(sessionId, chatId, messageId);
        const media = await message.getChatMedia(sessionId, chatId, found.waMessageId, {
          start: offset,
          end: Math.min(offset + length - 1, Number.MAX_SAFE_INTEGER),
        });
        const chunks: Buffer[] = [];
        for await (const chunk of media.stream) chunks.push(chunk as Buffer);
        const data = Buffer.concat(chunks);
        const totalBytes = media.totalSize!;
        return {
          mimetype: found.mimetype.slice(0, CHUNK_MIMETYPE_MAX_CHARS),
          totalBytes,
          offset,
          length: data.length,
          eof: offset + data.length >= totalBytes,
          data: data.toString('base64'),
        };
      },
    }),
  ];
}
