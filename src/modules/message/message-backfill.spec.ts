import 'reflect-metadata';
import * as http from 'http';
import type { AddressInfo } from 'net';
import { NotImplementedException, ValidationPipe, type INestApplication } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { DataSource, Repository } from 'typeorm';
import { GLOBAL_VALIDATION_OPTIONS } from '../../config/app-validation';
import { EngineNotReadyError } from '../../common/errors/engine-not-ready.error';
import { EngineNotSupportedError } from '../../common/errors/engine-not-supported.error';
import { LoggerService } from '../../common/services/logger.service';
import { HookManager } from '../../core/hooks';
import { EngineRegistry } from '../../engine/engine-registry.service';
import { inboundMediaMaxBytes } from '../../engine';
import { rememberChatOfPage } from '../../engine/identity/wa-id';
import { EngineStatus, type IncomingMessage } from '../../engine/interfaces/whatsapp-engine.interface';
import { ApiKeyCapability } from '../auth/api-key-permissions';
import { CAPABILITIES_KEY, CHAT_SCOPED_KEY, REQUIRED_ROLE_KEY } from '../auth/decorators/auth.decorators';
import { ApiKeyRole } from '../auth/entities/api-key.entity';
import { ApiKeyGuard } from '../auth/guards/api-key.guard';
import { MessageProjector } from '../session/message-projector.service';
import { Session, SessionStatus } from '../session/entities/session.entity';
import { Message } from './entities/message.entity';
import { MessageBackfillController } from './message-backfill.controller';
import { MessageBackfillService } from './message-backfill.service';
import { MessageService } from './message.service';

const SINCE = Date.UTC(2026, 11, 2, 17);
const UNTIL = Date.UTC(2026, 11, 4, 9);
const at = (minutes: number): number => SINCE / 1000 + minutes * 60;
const CHAT = '628111@c.us';
const OTHER = '628333@c.us';
const SELF = '628222@c.us';

function msg(id: string, minutes: number, over: Partial<IncomingMessage> = {}): IncomingMessage {
  return {
    id,
    chatId: CHAT,
    from: CHAT,
    to: SELF,
    body: `body ${id}`,
    type: 'text',
    kind: 'user',
    isGroup: false,
    fromMe: false,
    timestamp: at(minutes),
    ...over,
  } as IncomingMessage;
}

const pdf = { mimetype: 'application/pdf', filename: 'a.pdf', data: 'JVBERg==', sizeBytes: 4 };

/** Every method any caller asks this service for is a recorded mock. */
function spyService() {
  const calls: string[] = [];
  const service = new Proxy(
    {},
    {
      get: (_target, prop) =>
        prop === 'then'
          ? undefined
          : () => {
              calls.push(String(prop));
              return undefined;
            },
    },
  );
  return { service: service as never, calls };
}

describe('message backfill', () => {
  let ds: DataSource;
  let messages: Repository<Message>;
  let sessionId: string;
  let histories: Record<string, IncomingMessage[]>;
  let held: Record<string, string>;
  /** What the media read gives a message instead of its PDF, by id. */
  let media: Record<string, IncomingMessage['media']>;
  let engine: { getStatus: jest.Mock; getChats: jest.Mock; getChatHistory: jest.Mock };
  let webhooks: ReturnType<typeof spyService>;
  let events: ReturnType<typeof spyService>;
  let automation: ReturnType<typeof spyService>;
  let hookExecute: jest.SpyInstance;
  let lids: Record<string, string>;
  let backfill: MessageBackfillService;

  beforeEach(async () => {
    jest.spyOn(LoggerService.prototype, 'log').mockImplementation(() => undefined);
    jest.spyOn(LoggerService.prototype, 'warn').mockImplementation(() => undefined);
    ds = await new DataSource({
      type: 'better-sqlite3',
      database: ':memory:',
      entities: [Session, Message],
      synchronize: true,
    }).initialize();
    messages = ds.getRepository(Message);
    sessionId = (
      await ds
        .getRepository(Session)
        .save(ds.getRepository(Session).create({ name: 'b', status: SessionStatus.READY, config: {} }))
    ).id;

    histories = {
      [CHAT]: [msg('OLD', -10), msg('A', 1), msg('B', 2, { type: 'document' }), msg('LATE', 60 * 48)],
    };
    held = {};
    media = {};
    lids = {};
    // As the engine does: the newest `limit` entries, oldest first; media only when asked for.
    engine = {
      getStatus: jest.fn().mockReturnValue(EngineStatus.READY),
      getChats: jest.fn().mockResolvedValue([]),
      getChatHistory: jest.fn((chatId: string, limit: number, includeMedia: boolean) => {
        const page = (histories[chatId] ?? []).slice(-limit).map(m => ({
          ...m,
          chatId,
          ...(includeMedia && (m.type === 'document' || m.id in media)
            ? { media: m.id in media ? media[m.id] : { ...pdf } }
            : {}),
        }));
        if (held[chatId]) rememberChatOfPage(page, held[chatId]);
        return Promise.resolve(page);
      }),
    };
    const engines = new EngineRegistry();
    engines.set(sessionId, engine as never);

    const lidStore = {
      findPhoneForLid: jest.fn((lid: string) =>
        Promise.resolve(Object.keys(lids).find(phone => lids[phone] === lid) ?? null),
      ),
      findLidsForPhone: jest.fn((phone: string) => Promise.resolve(lids[phone] ? [lids[phone]] : [])),
      phonesForLidsPersisted: jest.fn().mockResolvedValue({}),
      lidsForPhonesPersisted: jest.fn().mockResolvedValue({}),
    };
    webhooks = spyService();
    events = spyService();
    automation = spyService();
    const hooks = new HookManager();
    hookExecute = jest.spyOn(hooks, 'execute');
    const projector = new MessageProjector(
      messages,
      ds.getRepository(Session),
      engines,
      events.service,
      webhooks.service,
      hooks,
      {} as never,
      {} as never,
      undefined,
      undefined,
      automation.service,
      lidStore as never,
    );
    // The constructor wires itself to its collaborators; only what a backfill calls is of interest.
    for (const spy of [webhooks, events, automation]) spy.calls.length = 0;
    const none = {} as never;
    const messageService = new MessageService(messages, engines, projector, hooks, lidStore as never, none, none);
    backfill = new MessageBackfillService(engines, messageService, projector);
  });

  afterEach(async () => {
    await ds.destroy();
    jest.restoreAllMocks();
  });

  const run = (over: Record<string, unknown> = {}) =>
    backfill.backfill(sessionId, { since: SINCE, until: UNTIL, chatIds: [CHAT], ...over });
  const rows = () => messages.find({ where: { sessionId }, order: { timestamp: 'ASC' } });
  const ids = async (): Promise<string[]> => (await rows()).map(r => r.waMessageId);
  const store = (waMessageId: string, chatId = CHAT) =>
    messages.save(
      messages.create({ sessionId, waMessageId, chatId, from: chatId, to: SELF, body: 'live', type: 'text' }),
    );

  it('inserts only the missing messages of the window, with media and WhatsApp’s own time', async () => {
    await store('A');

    const result = await run();

    expect(result).toEqual({
      chatsScanned: 1,
      chatsWithGap: 1,
      missing: 1,
      inserted: 1,
      alreadyStored: 1,
      mediaStored: 1,
      mediaOmitted: 0,
      deferred: 0,
      deferredIds: [],
      truncated: [],
      errors: [],
    });
    expect((await ids()).sort()).toEqual(['A', 'B']);
    const row = await messages.findOneByOrFail({ sessionId, waMessageId: 'B' });
    expect(row.metadata).toEqual({ media: pdf });
    expect(row.createdAt.getTime()).toBe(at(2) * 1000);
    expect((await messages.findOneByOrFail({ sessionId, waMessageId: 'A' })).body).toBe('live');
  });

  it('inserts nothing on a second run and downloads no media for it', async () => {
    await run();
    engine.getChatHistory.mockClear();

    await expect(run()).resolves.toMatchObject({ inserted: 0, missing: 0, alreadyStored: 2, chatsWithGap: 0 });

    expect(engine.getChatHistory.mock.calls).toEqual([[CHAT, 500, false]]);
  });

  it('finds the window without media, then downloads media from its first message on', async () => {
    await run();

    expect(engine.getChatHistory.mock.calls).toEqual([
      [CHAT, 500, false],
      [CHAT, 3, true],
    ]);
  });

  it('reads further back when the newer page lacks a message of the window', async () => {
    const first = engine.getChatHistory.getMockImplementation() as (...args: unknown[]) => unknown;
    engine.getChatHistory.mockImplementationOnce((...args: unknown[]) => first(...args));
    // Two newer messages arrive between the passes, which pushes the window out of a page of the old size.
    engine.getChatHistory.mockImplementation((...args: unknown[]) => {
      if (args[2] && histories[CHAT].length === 4) histories[CHAT].push(msg('N1', 60 * 49), msg('N2', 60 * 50));
      return first(...args);
    });

    await expect(run()).resolves.toMatchObject({ inserted: 2, mediaStored: 1 });
    expect((await ids()).sort()).toEqual(['A', 'B']);
  });

  it('stores no media payload with includeMedia false, and counts the marker', async () => {
    await expect(run({ includeMedia: false })).resolves.toMatchObject({
      inserted: 2,
      mediaStored: 0,
      mediaOmitted: 1,
    });
    expect(engine.getChatHistory).toHaveBeenCalledTimes(1);
  });

  /** The marker the engine gives for media it did not download, whatever the reason. */
  const marker = (sizeBytes: number) => ({ mimetype: 'application/pdf', omitted: true, sizeBytes });

  it.each([
    ['left out by the history budget', marker(1000)],
    ['of unknown size', marker(0)],
    ['absent', undefined],
  ])('defers a media message whose media is %s, and stores it when a later run gets it', async (_label, cut) => {
    media.B = cut;

    await expect(run()).resolves.toMatchObject({
      missing: 2,
      inserted: 1,
      mediaStored: 0,
      mediaOmitted: 0,
      deferred: 1,
      deferredIds: [{ chatId: CHAT, since: at(2) * 1000, ids: ['B'] }],
    });
    // The text message beside it is unaffected.
    expect(await ids()).toEqual(['A']);

    delete media.B;
    await expect(run()).resolves.toMatchObject({ inserted: 1, mediaStored: 1, deferred: 0, deferredIds: [] });
    expect((await messages.findOneByOrFail({ sessionId, waMessageId: 'B' })).metadata).toEqual({ media: pdf });
  });

  it('stores media over the per-file cap with its marker, which no later run could fetch', async () => {
    media.B = marker(inboundMediaMaxBytes() + 1);

    await expect(run()).resolves.toMatchObject({ inserted: 2, mediaOmitted: 1, deferred: 0, deferredIds: [] });

    expect((await messages.findOneByOrFail({ sessionId, waMessageId: 'B' })).metadata).toEqual({ media: media.B });
  });

  it('stores the marker when media downloads are switched off', async () => {
    process.env.MEDIA_DOWNLOAD_ENABLED = 'false';
    media.B = marker(1000);
    try {
      await expect(run()).resolves.toMatchObject({ inserted: 2, mediaOmitted: 1, deferred: 0 });
    } finally {
      delete process.env.MEDIA_DOWNLOAD_ENABLED;
    }
  });

  // A WhatsApp template, say: no later run brings media to a type that carries none, so it would never be stored.
  it('stores a message of no media type with its marker, and defers it never', async () => {
    histories[CHAT] = [msg('T', 1, { type: 'unknown' })];
    media.T = marker(1000);

    await expect(run()).resolves.toMatchObject({ inserted: 1, mediaOmitted: 1, deferred: 0, deferredIds: [] });

    expect((await messages.findOneByOrFail({ sessionId, waMessageId: 'T' })).metadata).toEqual({ media: media.T });
  });

  it('lists at most 50 deferred ids of a chat, and counts them all', async () => {
    histories[CHAT] = Array.from({ length: 60 }, (_, i) => msg(`D${i}`, i, { type: 'document' }));
    for (const m of histories[CHAT]) media[m.id] = marker(1000);

    const result = await run();

    expect(result).toMatchObject({ inserted: 0, deferred: 60 });
    expect(result.deferredIds).toHaveLength(1);
    expect(result.deferredIds[0].ids).toHaveLength(50);
  });

  it('writes nothing on a dry run', async () => {
    await expect(run({ dryRun: true })).resolves.toMatchObject({ chatsWithGap: 1, missing: 2, inserted: 0 });

    expect(await rows()).toEqual([]);
    expect(engine.getChatHistory).toHaveBeenCalledTimes(1);
  });

  it('calls no webhook, event or automation service and runs no hook', async () => {
    await run();

    expect(await ids()).toHaveLength(2);
    expect({ webhooks: webhooks.calls, events: events.calls, automation: automation.calls }).toEqual({
      webhooks: [],
      events: [],
      automation: [],
    });
    expect(hookExecute).not.toHaveBeenCalled();
  });

  it('scans the listed chats whose last message, in seconds, is not older than since', async () => {
    histories[OTHER] = [msg('C', 3, { from: OTHER })];
    engine.getChats.mockResolvedValue([
      { id: CHAT, timestamp: at(2) },
      { id: OTHER, timestamp: SINCE / 1000 },
      { id: '628444@c.us', timestamp: SINCE / 1000 - 1 },
    ]);

    await expect(run({ chatIds: undefined })).resolves.toMatchObject({ chatsScanned: 2, inserted: 3 });

    expect(new Set((engine.getChatHistory.mock.calls as Array<[string]>).map(call => call[0]))).toEqual(
      new Set([CHAT, OTHER]),
    );
  });

  it('stores under the id WhatsApp holds the chat under', async () => {
    held[CHAT] = '555000@lid';

    await run();

    expect((await rows()).map(r => r.chatId)).toEqual(['555000@lid', '555000@lid']);
  });

  it('counts a message stored under another form of its chat as stored', async () => {
    lids = { '628111': '555000' };
    held[CHAT] = '555000@lid';
    histories[CHAT] = [msg('false_555000@lid_AAA', 1), msg('false_555000@lid_BBB', 2)];
    await store('false_628111@c.us_AAA');

    await expect(run()).resolves.toMatchObject({ inserted: 1, alreadyStored: 1 });

    expect((await ids()).sort()).toEqual(['false_555000@lid_BBB', 'false_628111@c.us_AAA']);
  });

  it('records a failing chat and goes on with the others', async () => {
    const answer = engine.getChatHistory.getMockImplementation() as (...args: unknown[]) => Promise<unknown>;
    engine.getChatHistory.mockImplementation((...args: unknown[]) =>
      args[0] === OTHER ? Promise.reject(new Error('page died')) : answer(...args),
    );

    await expect(run({ chatIds: [OTHER, CHAT] })).resolves.toMatchObject({
      chatsScanned: 2,
      inserted: 2,
      errors: [{ chatId: OTHER, message: 'page died' }],
    });
  });

  it('names a chat whose page may not reach back to since', async () => {
    await expect(run({ perChatLimit: 3 })).resolves.toMatchObject({ truncated: [CHAT] });
    await expect(run({ perChatLimit: 4 })).resolves.toMatchObject({ truncated: [] });
  });

  it.each([
    ['longer than 31 days', { since: UNTIL - 31 * 86_400_000 - 1 }],
    ['empty', { since: UNTIL }],
  ])('refuses a window that is %s', async (_label, over) => {
    await expect(run(over)).rejects.toMatchObject({ status: 400 });
    expect(engine.getChatHistory).not.toHaveBeenCalled();
  });

  it('takes a window of 31 days', async () => {
    await expect(run({ since: UNTIL - 31 * 86_400_000 })).resolves.toMatchObject({ errors: [] });
  });

  it('refuses a session that is not ready', async () => {
    engine.getStatus.mockReturnValue(EngineStatus.INITIALIZING);

    await expect(run()).rejects.toBeInstanceOf(EngineNotReadyError);
    await expect(backfill.backfill('absent', { since: SINCE })).rejects.toMatchObject({ status: 400 });
  });

  it.each([
    ['with chats to scan', [CHAT]],
    ['with none', undefined],
  ])('answers 501 on an engine with no chat history, %s', async (_label, chatIds) => {
    engine.getChatHistory.mockImplementation(() => Promise.reject(new EngineNotSupportedError('getChatHistory')));

    await expect(run({ chatIds })).rejects.toBeInstanceOf(NotImplementedException);
  });
});

describe('POST /sessions/:sessionId/messages/backfill', () => {
  let app: INestApplication;
  let port: number;
  const service = { backfill: jest.fn().mockResolvedValue({ inserted: 0 }) };
  const keys: Record<string, Record<string, unknown>> = {
    operator: { id: 'o', role: ApiKeyRole.OPERATOR },
    viewer: { id: 'v', role: ApiKeyRole.VIEWER },
    scoped: { id: 's', role: ApiKeyRole.OPERATOR, allowedChats: [CHAT] },
  };

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [MessageBackfillController],
      providers: [{ provide: MessageBackfillService, useValue: service }],
    }).compile();
    app = moduleRef.createNestApplication();
    const rank = { viewer: 1, operator: 2, admin: 3 };
    app.useGlobalGuards(
      new ApiKeyGuard(
        {
          validateApiKey: (raw: string) => Promise.resolve(keys[raw]),
          hasPermission: (key: { role: ApiKeyRole }, role: ApiKeyRole) => rank[key.role] >= rank[role],
        } as never,
        new Reflector(),
        { get: () => undefined } as never,
        { logWarn: () => Promise.resolve() } as never,
        { isRestricted: (key: { allowedChats?: string[] }) => !!key.allowedChats?.length } as never,
      ),
    );
    app.useGlobalPipes(new ValidationPipe(GLOBAL_VALIDATION_OPTIONS));
    await app.listen(0, '127.0.0.1');
    port = ((app.getHttpServer() as http.Server).address() as AddressInfo).port;
  });
  afterAll(() => app.close());
  beforeEach(() => service.backfill.mockClear());

  const post = (key: string, body: unknown) =>
    new Promise<number>((resolve, reject) => {
      const request = http.request(
        {
          host: '127.0.0.1',
          port,
          method: 'POST',
          path: '/sessions/s1/messages/backfill',
          headers: { 'content-type': 'application/json', 'x-api-key': key },
          agent: false,
        },
        res => {
          res.resume();
          res.on('end', () => resolve(res.statusCode!));
        },
      );
      request.on('error', reject);
      request.end(JSON.stringify(body));
    });

  it('is operator-only, needs the messages read capability and is closed to chat-restricted keys', async () => {
    // eslint-disable-next-line @typescript-eslint/unbound-method -- reading route metadata, not invoking
    const handler = MessageBackfillController.prototype.backfill;
    expect(Reflect.getMetadata(REQUIRED_ROLE_KEY, handler)).toBe(ApiKeyRole.OPERATOR);
    expect(Reflect.getMetadata(CAPABILITIES_KEY, handler)).toEqual([ApiKeyCapability.MESSAGES_READ]);
    expect(Reflect.getMetadata(CHAT_SCOPED_KEY, handler)).toBeUndefined();

    await expect(post('viewer', { since: SINCE })).resolves.toBe(403);
    await expect(post('scoped', { since: SINCE })).resolves.toBe(403);
    expect(service.backfill).not.toHaveBeenCalled();
  });

  it('hands a valid body to the service', async () => {
    const body = { since: SINCE, until: UNTIL, chatIds: [CHAT], includeMedia: false, dryRun: true, perChatLimit: 2000 };

    await expect(post('operator', body)).resolves.toBe(200);

    expect(service.backfill).toHaveBeenCalledWith('s1', body);
  });

  it.each([
    ['no since', {}],
    ['a text since', { since: 'yesterday' }],
    ['501 chats', { since: 1, chatIds: Array.from({ length: 501 }, (_, i) => `${i}@c.us`) }],
    ['an empty chat list', { since: 1, chatIds: [] }],
    ['a chat id of no JID form', { since: 1, chatIds: ['abc'] }],
    ['a perChatLimit over 2000', { since: 1, perChatLimit: 2001 }],
    ['a perChatLimit of 0', { since: 1, perChatLimit: 0 }],
    ['a text dryRun', { since: 1, dryRun: 'yes' }],
    ['an unknown property', { since: 1, force: true }],
  ])('refuses %s', async (_label, body) => {
    await expect(post('operator', body)).resolves.toBe(400);
    expect(service.backfill).not.toHaveBeenCalled();
  });
});
