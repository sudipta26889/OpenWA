import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';
import type { ConfigService } from '@nestjs/config';

jest.mock('@aws-sdk/client-s3', () => {
  class Command {
    constructor(readonly input: unknown) {}
  }
  const send = jest.fn();
  return {
    S3Client: jest.fn(() => ({ send })),
    HeadBucketCommand: class extends Command {},
    CreateBucketCommand: class extends Command {},
    ListObjectsV2Command: class extends Command {},
    GetObjectCommand: class extends Command {},
    PutObjectCommand: class extends Command {},
    DeleteObjectCommand: class extends Command {},
    mockSend: send,
  };
});

import { GetObjectCommand } from '@aws-sdk/client-s3';
import { StorageService } from './storage.service';

const { mockSend } = jest.requireMock<{ mockSend: jest.Mock }>('@aws-sdk/client-s3');

const readAll = async (stream: Readable): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString();
};

describe('StorageService.openFile with a byte range', () => {
  const saved = { ...process.env };
  let dir: string;
  let service: StorageService | undefined;

  const make = async (config: Record<string, unknown>): Promise<StorageService> => {
    const values: Record<string, unknown> = { 'storage.localPath': dir, ...config };
    service = new StorageService({ get: (key: string) => values[key] } as unknown as ConfigService);
    await service.onModuleInit();
    return service;
  };

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owa-range-'));
    for (const key of Object.keys(process.env)) if (key.startsWith('S3_')) delete process.env[key];
    mockSend.mockReset();
  });

  afterEach(async () => {
    await service?.onModuleDestroy();
    service = undefined;
    process.env = { ...saved };
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it.each([
    [{ start: 0, end: 3 }, '0123'],
    [{ start: 3, end: 6 }, '3456'],
    [{ start: 8, end: 99 }, '89'],
    [{ start: 10, end: 20 }, ''],
    [{ start: 500, end: 600 }, ''],
  ])('reads only %p of a local file', async (range, expected) => {
    const storage = await make({ 'storage.type': 'local' });
    fs.writeFileSync(path.join(dir, 'a.bin'), '0123456789');

    const { stream, size, totalSize } = await storage.openFile('a.bin', range);

    expect({ size, totalSize, body: await readAll(stream) }).toEqual({
      size: expected.length,
      totalSize: 10,
      body: expected,
    });
  });

  const s3 = () => make({ 'storage.type': 's3', 'storage.s3': { accessKeyId: 'k', secretAccessKey: 's' } });
  const getInputs = (): Array<{ Range?: string }> =>
    (mockSend.mock.calls as Array<[{ input: { Range?: string } }]>)
      .map(([command]) => command)
      .filter(command => command instanceof GetObjectCommand)
      .map(command => command.input);

  it('asks S3 for the range and reports the size of the whole object', async () => {
    mockSend.mockImplementation((command: unknown) =>
      Promise.resolve(
        command instanceof GetObjectCommand
          ? { Body: Readable.from([Buffer.from('3456')]), ContentLength: 4, ContentRange: 'bytes 3-6/10' }
          : {},
      ),
    );
    const storage = await s3();

    const { stream, size, totalSize } = await storage.openFile('a.bin', { start: 3, end: 6 });

    expect({ size, totalSize, body: await readAll(stream) }).toEqual({ size: 4, totalSize: 10, body: '3456' });
    expect(getInputs().map(input => input.Range)).toEqual(['bytes=3-6']);
  });

  it('answers an S3 range past the end with no bytes and the size of the object', async () => {
    mockSend.mockImplementation((command: { input: { Range?: string } }) => {
      if (!(command instanceof GetObjectCommand)) return Promise.resolve({});
      if (command.input && (command.input as { Range?: string }).Range === 'bytes=0-0') {
        return Promise.resolve({ Body: Readable.from([Buffer.from('0')]), ContentRange: 'bytes 0-0/10' });
      }
      return Promise.reject(Object.assign(new Error('range'), { name: 'InvalidRange' }));
    });
    const storage = await s3();

    const { stream, size, totalSize } = await storage.openFile('a.bin', { start: 50, end: 60 });

    expect({ size, totalSize, body: await readAll(stream) }).toEqual({ size: 0, totalSize: 10, body: '' });
  });
});
