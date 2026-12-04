import { Readable } from 'stream';
import { BadRequestException, NotFoundException } from '@nestjs/common';
import { MediaLinkService } from '../../../modules/message/media-link';
import { CHAT_ID_MAX_LENGTH } from '../../../modules/message/dto/send-message.dto';
import { MESSAGE_REFERENCE_MAX_LENGTH } from '../../../modules/message/message-window';
import type { MessageService } from '../../../modules/message/message.service';
import type { AuthService } from '../../../modules/auth/auth.service';
import { DEFAULT_MCP_MAX_RESULT_BYTES, smartToolResult } from '../../../modules/mcp/tool-result';
import { invokeTool } from '../tool-invoker';
import { mediaTools } from './media.tools';

const FILE = Buffer.from(Array.from({ length: 150_000 }, (_, i) => i % 251));
const INPUT = { sessionId: 's1', chatId: '628111@c.us', messageId: '5b0c2f1e-7a3d-4c9e-9f10-2d6b8e4a1c37' };

const auth = {
  validateApiKey: jest.fn().mockResolvedValue({ id: 'k1', allowedSessions: null }),
  hasPermission: jest.fn().mockReturnValue(true),
} as unknown as AuthService;

function setup(found: Record<string, unknown> = {}) {
  const stream = Readable.from([FILE]);
  const message = {
    findMediaMessage: jest.fn().mockResolvedValue({
      waMessageId: 'WA1',
      filename: 'photo.jpg',
      mimetype: 'image/jpeg',
      sizeBytes: null,
      ...found,
    }),
    getChatMedia: jest.fn((_s: string, _c: string, _m: string, range?: { start: number; end: number }) => {
      if (!range) return Promise.resolve({ stream, size: FILE.length, mimetype: 'image/jpeg' });
      const slice = FILE.subarray(range.start, range.end + 1);
      return Promise.resolve({
        stream: Readable.from(slice.length ? [slice] : []),
        size: slice.length,
        totalSize: FILE.length,
        mimetype: 'image/jpeg',
      });
    }),
  };
  const links = new MediaLinkService();
  const tools = mediaTools(message as unknown as MessageService, links);
  const call = (name: string, input: Record<string, unknown>) =>
    invokeTool(
      tools.find(t => t.name === name)!,
      input,
      'key',
      auth,
    ) as Promise<Record<string, unknown>>;
  const schema = (name: string) => tools.find(t => t.name === name)!.inputSchema;
  return { message, links, tools, call, schema, stream };
}

describe('media tools', () => {
  const saved = process.env.BASE_URL;
  beforeEach(() => {
    process.env.BASE_URL = 'https://wa.example.test/';
  });
  afterAll(() => {
    if (saved === undefined) delete process.env.BASE_URL;
    else process.env.BASE_URL = saved;
  });

  it('are read tools, fenced on the chat, whose results are untrusted', () => {
    const { tools } = setup();
    expect(tools.map(t => [t.name, t.tier, t.sessionScoped, t.chatScope, t.returnsUntrustedContent])).toEqual([
      ['MediaGet', 'read', true, ['chatId'], true],
      ['MediaGetChunk', 'read', true, ['chatId'], true],
    ]);
  });

  describe('MediaGet', () => {
    it('answers a link for the WhatsApp id of the row and holds no stream', async () => {
      const { call, links, message, stream } = setup();

      const result = await call('MediaGet', INPUT);

      expect(message.findMediaMessage).toHaveBeenCalledWith('s1', '628111@c.us', INPUT.messageId);
      expect(message.getChatMedia).toHaveBeenCalledWith('s1', '628111@c.us', 'WA1');
      expect(stream.destroyed).toBe(true);
      expect(result).toMatchObject({ filename: 'photo.jpg', mimetype: 'image/jpeg', sizeBytes: FILE.length });
      const url = result.url as string;
      expect(url.startsWith('https://wa.example.test/api/media-links/')).toBe(true);
      const payload = links.verify(url.split('/').pop()!)!;
      expect(payload).toMatchObject({ s: 's1', c: '628111@c.us', m: 'WA1' });
      expect(result.expiresAt).toBe(new Date(payload.e * 1000).toISOString());
    });

    it('prefers the size the row states', async () => {
      const { call } = setup({ sizeBytes: 42 });
      await expect(call('MediaGet', INPUT)).resolves.toMatchObject({ sizeBytes: 42 });
    });

    it.each([undefined, '', '  '])('refuses to mint a link when BASE_URL is %p', async value => {
      if (value === undefined) delete process.env.BASE_URL;
      else process.env.BASE_URL = value;
      const { call } = setup();

      await expect(call('MediaGet', INPUT)).rejects.toThrow(/BASE_URL/);
    });

    it('passes on the 404 of a row with nothing to serve', async () => {
      const { call, message } = setup();
      message.getChatMedia.mockRejectedValueOnce(new NotFoundException('No media stored for this message'));

      await expect(call('MediaGet', INPUT)).rejects.toBeInstanceOf(NotFoundException);
    });
  });

  describe('MediaGetChunk', () => {
    it.each([
      ['start', 0, 100, 100, false],
      ['middle', 70_000, 100, 100, false],
      ['end', FILE.length - 40, 100, 40, true],
      ['exact end', FILE.length, 100, 0, true],
      ['past the end', FILE.length + 5000, 100, 0, true],
    ])('slices at the %s', async (_label, offset, length, got, eof) => {
      const { call } = setup();

      const result = await call('MediaGetChunk', { ...INPUT, offset, length });

      expect(result).toEqual({
        mimetype: 'image/jpeg',
        totalBytes: FILE.length,
        offset,
        length: got,
        eof,
        data: FILE.subarray(offset, offset + length).toString('base64'),
      });
    });

    it('reads 61440 bytes from the start by default, as a ranged read', async () => {
      const { call, message } = setup();

      const result = await call('MediaGetChunk', INPUT);

      expect(result).toMatchObject({ offset: 0, length: 61_440, eof: false });
      expect(message.getChatMedia).toHaveBeenCalledWith('s1', '628111@c.us', 'WA1', { start: 0, end: 61_439 });
    });

    it('reassembles to the whole file', async () => {
      const { call } = setup();
      const parts: Buffer[] = [];
      for (let offset = 0, eof = false; !eof;) {
        const result = await call('MediaGetChunk', { ...INPUT, offset });
        parts.push(Buffer.from(result.data as string, 'base64'));
        offset += result.length as number;
        eof = result.eof as boolean;
      }
      expect(Buffer.concat(parts).equals(FILE)).toBe(true);
    });

    it.each([{ length: 0 }, { length: 61_441 }, { offset: -1 }, { offset: 1.5 }])('refuses %p', async over => {
      const { call, schema } = setup();
      expect(schema('MediaGetChunk').safeParse({ ...INPUT, ...over }).success).toBe(false);
      await expect(call('MediaGetChunk', { ...INPUT, ...over })).rejects.toBeInstanceOf(BadRequestException);
    });

    it('accepts a length of 61440', () => {
      const { schema } = setup();
      expect(schema('MediaGetChunk').safeParse({ ...INPUT, length: 61_440 }).success).toBe(true);
    });

    it('stays under the MCP result cap in the worst case', async () => {
      const { call } = setup({ mimetype: '\u0001'.repeat(100_000) });

      const result = await call('MediaGetChunk', {
        sessionId: 's'.repeat(128),
        chatId: 'c'.repeat(CHAT_ID_MAX_LENGTH),
        messageId: 'm'.repeat(MESSAGE_REFERENCE_MAX_LENGTH),
        offset: 61_440,
      });
      const framed = smartToolResult(result, DEFAULT_MCP_MAX_RESULT_BYTES, { untrustedContent: true });
      const [item] = framed.content as Array<{ text: string }>;

      expect(Buffer.byteLength(JSON.stringify(framed))).toBeLessThanOrEqual(100_000);
      expect(item.text).not.toContain('[truncated');
    });
  });
});
