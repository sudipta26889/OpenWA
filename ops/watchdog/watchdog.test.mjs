import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./watchdog.sh', import.meta.url));

test('restarts a session named in a death log line, using its own key', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'watchdog-'));
  const stub = (name, body) => {
    writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(dir, name), 0o755);
  };
  stub('docker', `echo '{"sessionId":"abc-1","message":"Target closed"}'`);
  stub('sleep', 'exec /bin/sleep 0.05');

  const calls = [];
  const server = createServer((req, res) => {
    calls.push({ route: `${req.method} ${req.url}`, key: req.headers['x-api-key'] });
    res.setHeader('content-type', 'application/json');
    res.end(req.method === 'GET' ? '[{"id":"abc-1","status":"ready"}]' : '{}');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));

  const child = spawn('sh', [script], {
    stdio: 'ignore',
    env: {
      PATH: `${dir}:${process.env.PATH}`,
      WATCHDOG_API_KEY: 'test-key',
      WATCHDOG_API_URL: `http://127.0.0.1:${server.address().port}`,
      WATCHDOG_STATE_DIR: join(dir, 'state'),
      WATCHDOG_BACKSTOP_SECONDS: '0',
      WATCHDOG_DEBOUNCE_SECONDS: '0',
    },
  });

  try {
    const posts = () => calls.filter(c => c.route.startsWith('POST')).map(c => c.route);
    for (let i = 0; i < 200 && posts().length < 2; i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.deepEqual(posts().slice(0, 2), ['POST /api/sessions/abc-1/stop', 'POST /api/sessions/abc-1/start']);
    assert.ok(calls.every(c => c.key === 'test-key'));
  } finally {
    child.kill('SIGKILL');
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Run the script against a fake API whose session list is `sessions`, with `docker logs` printing `logs`, until the
 * list has been read `reads` times or two POSTs were made. Answers the POST routes and the script's own output.
 */
async function runWatchdog({ sessions, logs = '', until }) {
  const dir = mkdtempSync(join(tmpdir(), 'watchdog-'));
  const stub = (name, body) => {
    writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(dir, name), 0o755);
  };
  writeFileSync(join(dir, 'logs'), logs);
  stub('docker', `echo polled >> ${join(dir, 'polls')}\ncat ${join(dir, 'logs')}`);
  stub('sleep', 'exec /bin/sleep 0.05');

  const posts = [];
  const server = createServer((req, res) => {
    if (req.method === 'POST') posts.push(`${req.method} ${req.url}`);
    res.setHeader('content-type', 'application/json');
    res.end(req.method === 'GET' ? JSON.stringify(sessions) : '{}');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));

  let output = '';
  const child = spawn('sh', [script], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: `${dir}:${process.env.PATH}`,
      WATCHDOG_API_KEY: 'test-key',
      WATCHDOG_API_URL: `http://127.0.0.1:${server.address().port}`,
      WATCHDOG_STATE_DIR: join(dir, 'state'),
      WATCHDOG_BACKSTOP_SECONDS: '0',
      WATCHDOG_DEBOUNCE_SECONDS: '0',
    },
  });
  child.stdout.on('data', chunk => (output += chunk));
  child.stderr.on('data', chunk => (output += chunk));

  const polls = () => (existsSync(join(dir, 'polls')) ? readFileSync(join(dir, 'polls'), 'utf8').split('\n').length - 1 : 0);
  try {
    for (let i = 0; i < 200 && !until({ posts, polls: polls() }); i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    return { posts: [...posts], output, polls: polls() };
  } finally {
    child.kill('SIGKILL');
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const DEATH_LINE = '{"sessionId":"abc-1","message":"Session engine failed: x","action":"engine_error"}\n';
const session = (status, lastError = null) => [{ id: 'abc-1', status, lastError }];
const RESTART = ['POST /api/sessions/abc-1/stop', 'POST /api/sessions/abc-1/start'];
const restarted = ({ posts }) => posts.length >= 2;
const polledThrice = ({ posts, polls }) => posts.length >= 2 || polls >= 3;

for (const status of ['ready', 'failed']) {
  test(`engine death restarts a ${status} session`, async () => {
    const { posts } = await runWatchdog({ sessions: session(status, 'boom'), logs: DEATH_LINE, until: restarted });
    assert.deepEqual(posts.slice(0, 2), RESTART);
  });
}

for (const status of ['initializing', 'authenticating', 'disconnected', 'created']) {
  test(`engine death leaves a ${status} session to OpenWA's own reconnect`, async () => {
    const { posts, output, polls } = await runWatchdog({
      sessions: session(status, 'net::ERR_NAME_NOT_RESOLVED'),
      logs: DEATH_LINE,
      until: polledThrice,
    });
    assert.ok(polls >= 3, output);
    assert.deepEqual(posts, []);
    assert.match(output, new RegExp(`skip abc-1: reconnect in progress \\(status=${status}\\)`));
  });
}

for (const status of ['qr_ready', 'action_required']) {
  test(`engine death never restarts a ${status} session`, async () => {
    const { posts, polls } = await runWatchdog({ sessions: session(status), logs: DEATH_LINE, until: polledThrice });
    assert.ok(polls >= 3);
    assert.deepEqual(posts, []);
  });
}

for (const lastError of [
  'net::ERR_NAME_NOT_RESOLVED at https://web.whatsapp.com/',
  'net::ERR_INTERNET_DISCONNECTED at https://web.whatsapp.com/',
  'getaddrinfo ENOTFOUND web.whatsapp.com',
  'getaddrinfo EAI_AGAIN web.whatsapp.com',
  'read ECONNRESET',
  'connect ECONNREFUSED 1.2.3.4:443',
  'connect ETIMEDOUT 1.2.3.4:443',
  'connect ENETUNREACH 1.2.3.4:443',
  'connect EHOSTUNREACH 1.2.3.4:443',
  'Navigation timeout of 30000 ms exceeded',
  'first line\nread ECONNRESET \\n',
]) {
  test(`restarts a failed session whose error is transient: ${JSON.stringify(lastError)}`, async () => {
    const { posts, output } = await runWatchdog({ sessions: session('failed', lastError), until: restarted });
    assert.deepEqual(posts.slice(0, 2), RESTART, output);
    assert.match(output, /reason=transient-network/);
  });
}

for (const lastError of ['Authentication failed', 'Protocol error: Target closed', null]) {
  test(`leaves a failed session alone when its error is ${JSON.stringify(lastError)}`, async () => {
    const { posts, polls } = await runWatchdog({ sessions: session('failed', lastError), until: polledThrice });
    assert.ok(polls >= 3);
    assert.deepEqual(posts, []);
  });
}

test('leaves a ready session with an old transient error alone', async () => {
  const { posts, polls } = await runWatchdog({
    sessions: session('ready', 'read ECONNRESET'),
    until: polledThrice,
  });
  assert.ok(polls >= 3);
  assert.deepEqual(posts, []);
});
