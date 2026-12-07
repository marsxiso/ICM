const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { test } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');

const backendDir = path.resolve(__dirname, '..');
const serverPath = path.join(backendDir, 'mic2-server.js');
const preloadPath = path.join(backendDir, 'test-support', 'mock-runtime.cjs');

function request(url, { method = 'GET', body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, {
      method,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.once('error', reject);
    if (body !== undefined) req.write(JSON.stringify(body));
    req.end();
  });
}

async function reservePort() {
  const listener = net.createServer();
  await new Promise((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const { port } = listener.address();
  await new Promise((resolve, reject) => {
    listener.close((error) => error ? reject(error) : resolve());
  });
  return port;
}

async function waitForServer(child, url, output) {
  const deadline = Date.now() + 10_000;
  let lastError = 'no response';
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`API process exited early. Output: ${output()}`);
    }
    try {
      const response = await request(url);
      if (response.status === 200) return;
      lastError = `HTTP ${response.status}`;
    } catch (error) {
      lastError = error.message;
    }
    await delay(50);
  }
  throw new Error(`API did not start in time (${lastError}). Output: ${output()}`);
}

test('login limiter enforces account/IP thresholds and Retry-After', async (t) => {
  const port = await reservePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  let output = '';
  const child = spawn(process.execPath, ['--require', preloadPath, serverPath], {
    cwd: backendDir,
    env: {
      ...process.env,
      DATABASE_URL: 'postgresql://test:test@127.0.0.1/test_only',
      JWT_SECRET: 'test-only-secret-not-used-for-real-authentication',
      PORT: String(port),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => { output += chunk.toString(); });
  child.stderr.on('data', (chunk) => { output += chunk.toString(); });

  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill('SIGTERM');
      await Promise.race([exited, delay(3_000)]);
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
  });

  await waitForServer(child, `${baseUrl}/`, () => output);

  async function loginAs(login) {
    return request(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      body: { login, password: 'invalid-test-password' },
    });
  }

  const pairLogin = `missing-${Date.now()}`;
  for (let attempt = 1; attempt <= 10; attempt += 1) {
    const response = await loginAs(pairLogin);
    assert.equal(response.status, 401, `attempt ${attempt} should reach authentication`);
  }

  const pairBlocked = await loginAs(pairLogin);
  assert.equal(pairBlocked.status, 429, 'the 11th failure for one account/IP pair should be blocked');
  const pairRetryAfter = Number(pairBlocked.headers['retry-after']);
  assert.ok(Number.isInteger(pairRetryAfter) && pairRetryAfter > 0, 'blocked response should include Retry-After');

  for (let attempt = 0; attempt < 40; attempt += 1) {
    const response = await loginAs(`missing-${Date.now()}-${attempt}`);
    assert.equal(response.status, 401, `unique account attempt ${attempt + 1} should reach authentication`);
  }

  const ipBlocked = await loginAs(`missing-ip-limit-${Date.now()}`);
  assert.equal(ipBlocked.status, 429, 'the 51st failure from one IP should be blocked');
  const ipRetryAfter = Number(ipBlocked.headers['retry-after']);
  assert.ok(Number.isInteger(ipRetryAfter) && ipRetryAfter > 0, 'IP block should include Retry-After');
});
