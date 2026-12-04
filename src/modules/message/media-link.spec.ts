import { createHmac } from 'crypto';
import * as http from 'http';
import type { AddressInfo } from 'net';
import { Readable } from 'stream';
import { NotFoundException, type INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { In } from 'typeorm';
import { PUBLIC_KEY } from '../auth/decorators/auth.decorators';
import {
  attachmentDisposition,
  MediaLinkService,
  redactMediaLinkPath,
  signMediaToken,
  verifyMediaToken,
} from './media-link';
import { MediaLinkController } from './media-link.controller';
import { MessageService } from './message.service';

const KEY = Buffer.alloc(32, 7);
const PAYLOAD = { s: 'sess-1', c: '628111@c.us', m: 'false_628111@c.us_WA1', e: 2_000_000_000 };

const sign = (part: string): string => createHmac('sha256', KEY).update(part).digest('base64url');

describe('media link token', () => {
  const token = signMediaToken(KEY, PAYLOAD);
  const [body, signature] = token.split('.');
  const flip = (s: string): string => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);

  it('round trips', () => {
    expect(verifyMediaToken(KEY, token, PAYLOAD.e - 1)).toEqual(PAYLOAD);
  });

  it.each([
    ['a tampered payload', `${flip(body)}.${signature}`],
    ['a tampered signature', `${body}.${flip(signature)}`],
    ['a short signature', `${body}.${signature.slice(0, 10)}`],
    ['a long signature', `${body}.${signature}x`],
    ['no signature', body],
    ['three parts', `${token}.x`],
    ['garbage', '%%%..'],
    ['nothing', ''],
    ['signed text that is not JSON', `${'bm90anNvbg'}.${sign('bm90anNvbg')}`],
    ['signed null', `${'bnVsbA'}.${sign('bnVsbA')}`],
    ['another key', signMediaToken(Buffer.alloc(32, 8), PAYLOAD)],
    ['an expiry that is not an integer', signMediaToken(KEY, { ...PAYLOAD, e: 2_000_000_000.5 })],
    ['a missing field', signMediaToken(KEY, { s: 's', c: 'c', e: PAYLOAD.e } as never)],
  ])('refuses %s without throwing', (_label, bad) => {
    expect(verifyMediaToken(KEY, bad, PAYLOAD.e - 1)).toBeNull();
  });

  it('refuses an expired token', () => {
    expect(verifyMediaToken(KEY, token, PAYLOAD.e)).toBeNull();
  });

  describe('MediaLinkService', () => {
    const saved = process.env.MEDIA_LINK_SECRET;
    afterEach(() => {
      if (saved === undefined) delete process.env.MEDIA_LINK_SECRET;
      else process.env.MEDIA_LINK_SECRET = saved;
    });

    it('mints a link that lasts one hour', () => {
      jest.useFakeTimers({ now: 1_800_000_000_000 });
      try {
        const service = new MediaLinkService();
        const { token: minted, expiresAt } = service.mint('s1', 'c@c.us', 'WA1');
        expect(expiresAt).toBe(new Date(1_800_003_600_000).toISOString());
        expect(service.verify(minted)).toEqual({ s: 's1', c: 'c@c.us', m: 'WA1', e: 1_800_003_600 });
        jest.setSystemTime(1_800_003_600_000);
        expect(service.verify(minted)).toBeNull();
      } finally {
        jest.useRealTimers();
      }
    });

    it('shares links between processes only with a MEDIA_LINK_SECRET of 32 characters or more', () => {
      process.env.MEDIA_LINK_SECRET = 'x'.repeat(32);
      expect(new MediaLinkService().verify(new MediaLinkService().mint('s', 'c', 'm').token)).not.toBeNull();
      process.env.MEDIA_LINK_SECRET = 'short';
      expect(new MediaLinkService().verify(new MediaLinkService().mint('s', 'c', 'm').token)).toBeNull();
    });
  });

  it('is cut out of a logged path', () => {
    expect(redactMediaLinkPath(`/api/media-links/${token}`)).toBe('/api/media-links/<redacted>');
    expect(redactMediaLinkPath(`/API/Media-Links/${token}?x=1`)).toBe('/API/Media-Links/<redacted>?x=1');
    expect(redactMediaLinkPath('/api/sessions')).toBe('/api/sessions');
  });

  it('writes both filename forms of Content-Disposition', () => {
    expect(attachmentDisposition('a "b"\\\r\né (1)*\'.pdf')).toBe(
      'attachment; filename="a _b_____ (1)*\'.pdf"; ' +
        "filename*=UTF-8''a%20%22b%22%5C%0D%0A%C3%A9%20%281%29%2A%27.pdf",
    );
    expect(() => attachmentDisposition('lone\ud800')).not.toThrow();
  });
});

const UUID = '5b0c2f1e-7a3d-4c9e-9f10-2d6b8e4a1c37';
const INLINE = Buffer.from('0123456789');

function makeRow(over: Record<string, unknown> = {}) {
  return {
    id: UUID,
    sessionId: 'sess-1',
    chatId: '628111@c.us',
    waMessageId: 'WA1',
    type: 'image',
    metadata: { media: { mimetype: 'application/pdf', data: INLINE.toString('base64') } },
    ...over,
  };
}

function makeService(row: unknown, archive?: unknown, storage?: unknown) {
  const findOne = jest.fn().mockResolvedValue(row);
  const lid = { findPhoneForLid: jest.fn().mockResolvedValue(null), findLidsForPhone: jest.fn().mockResolvedValue([]) };
  const none = {} as never;
  const service = new MessageService(
    { findOne } as never,
    none,
    none,
    none,
    lid as never,
    none,
    none,
    archive as never,
    storage as never,
  );
  return { service, findOne };
}

const whereOf = (findOne: jest.Mock): Record<string, unknown> =>
  (findOne.mock.calls[0] as [{ where: Record<string, unknown> }])[0].where;

const readAll = async (stream: Readable): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString();
};

describe('MessageService.findMediaMessage', () => {
  it('looks a UUID up by row id, inside the session and every form of the chat', async () => {
    const { service, findOne } = makeService(makeRow());

    await expect(service.findMediaMessage('sess-1', '628111@c.us', UUID)).resolves.toEqual({
      waMessageId: 'WA1',
      filename: 'WA1.pdf',
      mimetype: 'application/pdf',
      sizeBytes: null,
    });
    const where = whereOf(findOne);
    expect(where).toEqual({ sessionId: 'sess-1', chatId: expect.anything() as unknown, id: UUID });
    expect(where.chatId).toEqual(In(['628111@c.us', '628111@s.whatsapp.net']));
  });

  it('looks anything else up by waMessageId', async () => {
    const { service, findOne } = makeService(makeRow());

    await service.findMediaMessage('sess-1', '628111@c.us', 'WA1');

    expect(whereOf(findOne)).toEqual({
      sessionId: 'sess-1',
      chatId: expect.anything() as unknown,
      waMessageId: 'WA1',
    });
  });

  it('takes the filename and size the row states', async () => {
    const media = { mimetype: 'application/pdf', filename: 'qc.pdf', sizeBytes: 11, omitted: true };
    const { service } = makeService(makeRow({ metadata: { media }, mediaMimetype: 'application/pdf' }));

    await expect(service.findMediaMessage('sess-1', '628111@c.us', 'WA1')).resolves.toMatchObject({
      filename: 'qc.pdf',
      sizeBytes: 11,
    });
  });

  it.each([
    ['no row', null],
    ['a revoked row', makeRow({ type: 'revoked' })],
    ['a row with no WhatsApp id', makeRow({ waMessageId: null })],
  ])('answers 404 for %s', async (_label, row) => {
    const { service } = makeService(row);

    await expect(service.findMediaMessage('sess-1', '628111@c.us', UUID)).rejects.toBeInstanceOf(NotFoundException);
  });
});

describe('MessageService.getChatMedia with a byte range', () => {
  it('slices the inline copy and reports the whole size', async () => {
    const { service } = makeService(makeRow());

    const media = await service.getChatMedia('sess-1', '628111@c.us', 'WA1', { start: 2, end: 5 });

    expect({ size: media.size, totalSize: media.totalSize, body: await readAll(media.stream) }).toEqual({
      size: 4,
      totalSize: 10,
      body: '2345',
    });
  });

  it('hands the range to the file store for an archived file', async () => {
    const openFile = jest.fn().mockResolvedValue({ stream: Readable.from(['23']), size: 2, totalSize: 10 });
    const archive = { getMedia: jest.fn().mockResolvedValue({ path: 'k', mimetype: 'image/jpeg' }) };
    const { service } = makeService(makeRow(), archive, { openFile });

    const media = await service.getChatMedia('sess-1', '628111@c.us', 'WA1', { start: 2, end: 3 });

    expect(openFile).toHaveBeenCalledWith('k', { start: 2, end: 3 });
    expect(media).toMatchObject({ size: 2, totalSize: 10, mimetype: 'image/jpeg' });
  });
});

describe('GET /media-links/:token', () => {
  let app: INestApplication;
  let port: number;
  const links = new MediaLinkService();
  const message = {
    findMediaMessage: jest.fn().mockResolvedValue({ filename: 'résumé "1".pdf' }),
    getChatMedia: jest.fn(),
  };

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [MediaLinkController],
      providers: [
        { provide: MessageService, useValue: message },
        { provide: MediaLinkService, useValue: links },
      ],
    }).compile();
    app = moduleRef.createNestApplication();
    await app.listen(0, '127.0.0.1');
    port = ((app.getHttpServer() as http.Server).address() as AddressInfo).port;
  });
  afterAll(() => app.close());

  beforeEach(() => {
    message.getChatMedia
      .mockReset()
      .mockResolvedValue({ stream: Readable.from([INLINE]), size: INLINE.length, mimetype: 'image/jpeg' });
  });

  const get = (route: string) =>
    new Promise<{ status?: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path: route, agent: false }, res => {
          let body = '';
          res.on('data', (chunk: Buffer) => (body += chunk.toString()));
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
        })
        .on('error', reject);
    });

  it('is public', () => {
    expect(Reflect.getMetadata(PUBLIC_KEY, MediaLinkController)).toBe(true);
  });

  it('serves the file as a named attachment that is not cached', async () => {
    const { token } = links.mint('sess-1', '628111@c.us', 'WA1');

    const answer = await get(`/media-links/${token}`);

    expect(answer.status).toBe(200);
    expect(answer.body).toBe(INLINE.toString());
    expect(answer.headers['content-type']).toBe('image/jpeg');
    expect(answer.headers['content-length']).toBe('10');
    expect(answer.headers['x-content-type-options']).toBe('nosniff');
    expect(answer.headers['cache-control']).toBe('private, no-store');
    expect(answer.headers['content-disposition']).toBe(
      `attachment; filename="r_sum_ _1_.pdf"; filename*=UTF-8''r%C3%A9sum%C3%A9%20%221%22.pdf`,
    );
    expect(message.getChatMedia).toHaveBeenCalledWith('sess-1', '628111@c.us', 'WA1');
  });

  it('answers every bad token with the same 404 and reads nothing', async () => {
    const expired = signMediaToken(KEY, { ...PAYLOAD, e: 1 });
    const { token } = links.mint('sess-1', '628111@c.us', 'WA1');

    const answers = [];
    for (const bad of ['garbage', 'a.b', expired, `${token}x`, `x${token}`]) {
      const { status, body } = await get(`/media-links/${bad}`);
      answers.push({ status, body });
    }

    expect(new Set(answers.map(a => JSON.stringify(a))).size).toBe(1);
    expect(answers[0].status).toBe(404);
    expect(message.getChatMedia).not.toHaveBeenCalled();
  });
});
