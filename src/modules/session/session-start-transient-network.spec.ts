import { SessionEngineLifecycle } from './session-engine-lifecycle.service';
import { EngineRegistry } from '../../engine/engine-registry.service';
import { Session, SessionStatus } from './entities/session.entity';
import { EngineStatus, type EngineEventCallbacks } from '../../engine/interfaces/whatsapp-engine.interface';
import { LoggerService } from '../../common/services/logger.service';

const ID = '77777777-7777-4777-8777-777777777777';
const DNS = 'net::ERR_NAME_NOT_RESOLVED at https://web.whatsapp.com/';

async function drain(): Promise<void> {
  for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
}

type Init = (callbacks: EngineEventCallbacks) => Promise<void>;

/** As the whatsapp-web.js adapter fails a launch: FAILED, then onError with the reason, then the rejection. */
const failing =
  (reason: string): Init =>
  callbacks => {
    callbacks.onStateChanged?.(EngineStatus.FAILED);
    callbacks.onError?.(reason);
    return Promise.reject(new Error(reason));
  };

function fixture(inits: Init[], config: Record<string, unknown> = {}) {
  const stored = {
    id: ID,
    name: 'start-transient',
    phone: null,
    config: { reconnectBaseDelay: 1000, ...config },
    status: SessionStatus.DISCONNECTED,
    desiredState: null,
    nodeId: null,
  } as unknown as Session;
  const statuses: SessionStatus[] = [];
  const repository = {
    findOne: jest.fn(() => Promise.resolve({ ...stored })),
    exists: jest.fn().mockResolvedValue(true),
    update: jest.fn((_where: unknown, patch: Partial<Session>) => {
      if (patch.status) statuses.push(patch.status);
      Object.assign(stored, patch);
      return Promise.resolve({ affected: 1 });
    }),
  };
  const engines: Array<Record<'initialize' | 'destroy' | 'forceDestroy' | 'disconnect' | 'logout', jest.Mock>> = [];
  let callbacks: EngineEventCallbacks = {};
  const factory = {
    create: jest.fn(() => {
      const init = inits[engines.length] ?? (() => Promise.resolve());
      const engine = {
        initialize: jest.fn((given: EngineEventCallbacks) => init((callbacks = given))),
        destroy: jest.fn().mockResolvedValue(undefined),
        forceDestroy: jest.fn().mockResolvedValue(undefined),
        disconnect: jest.fn().mockResolvedValue(undefined),
        logout: jest.fn().mockResolvedValue(undefined),
      };
      engines.push(engine);
      return engine;
    }),
    purgeSessionData: jest.fn().mockResolvedValue(undefined),
  };
  const errors = new Map<string, string>();
  const state = { attachTo: <T>(value: T): T => value, clear: jest.fn(), set: jest.fn(), get: jest.fn() };
  const registry = new EngineRegistry();
  const hooks = { execute: jest.fn().mockResolvedValue({ continue: true }) };
  const lifecycle = new SessionEngineLifecycle(
    repository as never,
    {} as never,
    factory as never,
    registry,
    { clear: jest.fn() } as never,
    { forgetSession: jest.fn() } as never,
    {
      ...state,
      set: (id: string, reason: string) => errors.set(id, reason),
      get: (id: string) => errors.get(id),
      clear: (id: string) => errors.delete(id),
    } as never,
    { ...state, clearIfDisprovedByReady: jest.fn() } as never,
    { clear: jest.fn(), getOwnIntent: jest.fn() } as never,
    { emitSessionStatus: jest.fn(), emitSessionDisconnected: jest.fn(), emitSessionAuthenticated: jest.fn() } as never,
    { dispatch: jest.fn().mockResolvedValue(undefined) } as never,
    hooks as never,
    {} as never,
    undefined,
    undefined,
    { logWarn: jest.fn().mockResolvedValue(undefined), logInfo: jest.fn().mockResolvedValue(undefined) } as never,
  );
  return {
    lifecycle,
    registry,
    engines,
    stored,
    statuses,
    errors,
    ready: () => callbacks.onReady?.('628123', 'Tester'),
    errorHooks: () => (hooks.execute.mock.calls as [string][]).filter(([name]) => name === 'session:error').length,
    start: () => lifecycle.start(ID).catch((error: unknown) => error),
    /** Past the first backoff step (1 s, plus up to 1 s of jitter). */
    backoff: async (ms = 2_100) => {
      await jest.advanceTimersByTimeAsync(ms);
      await drain();
    },
  };
}

describe('a start whose launch fails on the network', () => {
  beforeEach(() => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask', 'Date'] });
    for (const level of ['log', 'warn', 'error'] as const) {
      jest.spyOn(LoggerService.prototype, level).mockImplementation(() => undefined);
    }
  });
  afterEach(() => {
    jest.useRealTimers();
    jest.restoreAllMocks();
  });

  it('stays initializing and retries with backoff until it is ready', async () => {
    const f = fixture([failing(DNS), failing(DNS)]);

    expect(await f.start()).toMatchObject({ message: DNS });
    await drain();

    expect(f.statuses).not.toContain(SessionStatus.FAILED);
    expect(f.stored.status).toBe(SessionStatus.INITIALIZING);
    expect(f.errors.get(ID)).toBe(DNS);
    expect(f.errorHooks()).toBe(0);
    expect(f.registry.has(ID)).toBe(false);
    expect(f.engines[0].forceDestroy).toHaveBeenCalledTimes(1);
    // The claim and the concurrency slot stay held while the retry is pending.
    expect(f.lifecycle.isEngineActive(ID)).toBe(true);

    await f.backoff();
    expect(f.engines).toHaveLength(2);
    expect(f.statuses).not.toContain(SessionStatus.FAILED);

    await f.backoff(3_100);
    expect(f.engines).toHaveLength(3);
    f.ready();
    await drain();

    expect(f.stored.status).toBe(SessionStatus.READY);
    expect(f.statuses).not.toContain(SessionStatus.FAILED);
  });

  it('retries a rejection the engine did not report first', async () => {
    const f = fixture([() => Promise.reject(new Error(DNS))]);

    await f.start();
    await f.backoff();

    expect(f.engines).toHaveLength(2);
    expect(f.statuses).not.toContain(SessionStatus.FAILED);
  });

  it.each([
    ['an authentication failure', failing('Authentication failed: bad credentials')],
    ['another error', failing('chromium launch failed')],
    ['an unreported error', () => Promise.reject(new Error('Protocol error: Target closed'))],
  ])('stays terminal on %s', async (_label, init) => {
    const f = fixture([init]);

    await f.start();
    await f.backoff(10_000);

    expect(f.stored.status).toBe(SessionStatus.FAILED);
    expect(f.engines).toHaveLength(1);
    expect(f.registry.has(ID)).toBe(false);
    expect(f.lifecycle.isEngineActive(ID)).toBe(false);
  });

  it('is terminal as before when auto-reconnect is disabled', async () => {
    const f = fixture([failing(DNS)], { maxReconnectAttempts: 0 });

    await f.start();
    await f.backoff(10_000);

    expect(f.stored.status).toBe(SessionStatus.FAILED);
    expect(f.errorHooks()).toBe(1);
    expect(f.engines).toHaveLength(1);
  });

  it('lets a stop during the backoff cancel the retry', async () => {
    const f = fixture([failing(DNS)]);
    await f.start();

    await f.lifecycle.stop(ID);
    await f.backoff(10_000);

    expect(f.engines).toHaveLength(1);
    expect(f.statuses).not.toContain(SessionStatus.FAILED);
    expect(f.lifecycle.isEngineActive(ID)).toBe(false);
  });

  it('arms no retry when a stop lands while the launch is in flight', async () => {
    let fail: () => void = () => undefined;
    const f = fixture([() => new Promise<void>((_, reject) => (fail = () => reject(new Error(DNS))))]);
    const started = f.start();
    await drain();

    await f.lifecycle.stop(ID);
    fail();
    await started;
    await f.backoff(10_000);

    expect(f.engines).toHaveLength(1);
    expect(f.statuses).not.toContain(SessionStatus.FAILED);
    expect(f.lifecycle.isEngineActive(ID)).toBe(false);
  });

  it('applies a terminal report at once, while the launch is still in flight', async () => {
    const f = fixture([
      callbacks => {
        callbacks.onStateChanged?.(EngineStatus.FAILED);
        callbacks.onError?.('Authentication failed: bad credentials');
        return new Promise<void>(() => undefined);
      },
    ]);

    void f.start();
    await drain();

    expect(f.stored.status).toBe(SessionStatus.FAILED);
    expect(f.errorHooks()).toBe(1);
  });
});
