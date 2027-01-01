import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';

import { AgentApiError, createAgentApi, credentialsPath } from '../src/client.mjs';

function memoryFiles(store) {
  return {
    readFile: async (path) => {
      if (!Object.prototype.hasOwnProperty.call(store, path)) throw new Error('missing');
      return store[path];
    },
    writeFile: async (path, value) => {
      store[path] = value;
    },
    mkdir: async () => undefined,
    chmod: async () => undefined,
  };
}

function tokenResponse(body) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

test('refresh keeps the existing refresh token when the server omits it', async () => {
  const store = {};
  const api = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps: memoryFiles(store),
    now: () => 1000,
    fetchImpl: async () => tokenResponse({ access_token: 'new-access', expires_in: 60 }),
  });

  const next = await api.refresh({
    baseUrl: 'https://example.test',
    accessToken: 'old-access',
    refreshToken: 'keep-me',
  });

  assert.equal(next.accessToken, 'new-access');
  assert.equal(next.refreshToken, 'keep-me');
  assert.equal(JSON.parse(store['agent.json']).refreshToken, 'keep-me');
});

test('refresh replaces the refresh token when the server rotates it', async () => {
  const store = {};
  const api = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps: memoryFiles(store),
    now: () => 1000,
    fetchImpl: async () =>
      tokenResponse({ access_token: 'new-access', refresh_token: 'rotated', expires_in: 60 }),
  });

  const next = await api.refresh({
    baseUrl: 'https://example.test',
    accessToken: 'old-access',
    refreshToken: 'old-refresh',
  });

  assert.equal(next.refreshToken, 'rotated');
  assert.equal(JSON.parse(store['agent.json']).refreshToken, 'rotated');
});

const EXPOSURE_CHALLENGE = {
  parameters: {
    algorithm: 'PBKDF2/SHA-256',
    cost: 1000,
    keyLength: 32,
    nonce: '0123456789abcdef0123456789abcdef',
    salt: 'fedcba9876543210fedcba9876543210',
    keyPrefix: 'dbcd8b91',
  },
  signature: 'a'.repeat(64),
};

function exposureFetch(calls) {
  return async (url, options = {}) => {
    calls.push({ url, options });
    if (url.includes('/captcha/challenge')) {
      return new Response(JSON.stringify(EXPOSURE_CHALLENGE), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ report: { domain: 'example.com' }, emailed: false, subdomains: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
}

test('the exposure check works before login and sends no token', async () => {
  const calls = [];
  const api = createAgentApi({
    env: { MEROVEA_API_URL: 'https://api.test/' },
    credentialsPath: 'missing.json',
    fileOps: memoryFiles({}),
    fetchImpl: exposureFetch(calls),
  });

  const result = await api.exposureCheck({ domain: 'example.com' });

  assert.equal(calls[0].url, 'https://api.test/captcha/challenge?purpose=exposure');
  assert.equal(calls[1].url, 'https://api.test/exposure');
  assert.equal(calls[1].options.headers.authorization, undefined);
  assert.equal(JSON.parse(calls[1].options.body).domain, 'example.com');
  assert.deepEqual(result.subdomains, []);
});

test('the exposure check reuses the signed-in API base', async () => {
  const calls = [];
  const store = {
    'agent.json': JSON.stringify({ baseUrl: 'https://tenant.test/api', accessToken: 'a' }),
  };
  const api = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps: memoryFiles(store),
    fetchImpl: exposureFetch(calls),
  });

  await api.exposureCheck({ domain: 'example.com', email: 'a@example.test' });

  assert.equal(calls[0].url, 'https://tenant.test/api/captcha/challenge?purpose=exposure');
  assert.equal(calls[1].options.headers.authorization, undefined);
  assert.equal(JSON.parse(calls[1].options.body).email, 'a@example.test');
});

function response(status, body, contentType = 'application/json') {
  const payload = typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body);
  return new Response(payload, {
    status,
    headers: contentType === null ? {} : { 'content-type': contentType },
  });
}

function filesWith(initial = {}, overrides = {}) {
  const store = { ...initial };
  return {
    store,
    fileOps: {
      readFile: async (path) => {
        if (!Object.prototype.hasOwnProperty.call(store, path)) throw new Error('missing');
        return store[path];
      },
      writeFile: async (path, value) => {
        store[path] = value;
      },
      mkdir: async () => undefined,
      chmod: async () => undefined,
      ...overrides,
    },
  };
}

test('credentialsPath follows the platform and environment overrides', () => {
  assert.equal(
    credentialsPath({ env: { MEROVEA_AGENT_CONFIG: '/tmp/override.json' }, platform: 'linux', home: '/home/x' }),
    '/tmp/override.json',
  );
  assert.equal(
    credentialsPath({ env: { APPDATA: '/appdata' }, platform: 'win32', home: '/home/x' }),
    join('/appdata', 'merovea', 'agent.json'),
  );
  assert.equal(
    credentialsPath({ env: {}, platform: 'win32', home: '/home/x' }),
    join('/home/x', 'AppData', 'Roaming', 'merovea', 'agent.json'),
  );
  assert.equal(
    credentialsPath({ env: {}, platform: 'darwin', home: '/Users/x' }),
    join('/Users/x', 'Library', 'Application Support', 'merovea', 'agent.json'),
  );
  assert.equal(
    credentialsPath({ env: { XDG_CONFIG_HOME: '/config' }, platform: 'linux', home: '/home/x' }),
    join('/config', 'merovea', 'agent.json'),
  );
  assert.equal(
    credentialsPath({ env: {}, platform: 'linux', home: '/home/x' }),
    join('/home/x', '.config', 'merovea', 'agent.json'),
  );
});

test('credential reads and chmod failures stay non-fatal', async () => {
  const { store, fileOps } = filesWith({}, { chmod: async () => { throw new Error('denied'); } });
  const api = createAgentApi({ credentialsPath: 'agent.json', fileOps });
  assert.equal(await api.readCredentials(), null);
  await api.saveCredentials({ baseUrl: 'https://example.test' });
  assert.match(store['agent.json'], /example\.test/);
});

test('refresh rejects expired sessions and accepts scope rotation', async () => {
  const { store, fileOps } = filesWith();
  const failed = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps,
    fetchImpl: async () => response(401, { error: 'refresh expired' }),
  });
  await assert.rejects(
    failed.refresh({ baseUrl: 'https://example.test', refreshToken: 'old' }),
    (error) => error instanceof AgentApiError && /refresh expired/.test(error.message) && error.status === 401,
  );
  const plain = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps,
    fetchImpl: async () => response(503, 'upstream down', 'text/plain'),
  });
  await assert.rejects(plain.refresh({ baseUrl: 'https://example.test', refreshToken: 'old' }), /upstream down/);
  const accepted = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps,
    now: () => 1000,
    fetchImpl: async () =>
      response(200, { access_token: 'new', scope: 'assessments:read findings:read' }),
  });
  const next = await accepted.refresh({
    baseUrl: 'https://example.test',
    accessToken: 'old',
    refreshToken: 'keep',
    scopes: ['old'],
  });
  assert.deepEqual(next.scopes, ['assessments:read', 'findings:read']);
  assert.equal(next.accessExpiresAt, 1000 + 3600 * 1000);
  assert.equal(next.refreshExpiresAt, 1000 + 2592000 * 1000);
  assert.equal(JSON.parse(store['agent.json']).accessToken, 'new');
});

test('authenticated requests refresh expiring and rejected tokens', async () => {
  const { store, fileOps } = filesWith();
  const calls = [];
  const api = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps,
    now: () => 1000,
    fetchImpl: async (url, init) => {
      calls.push({ url, headers: init.headers });
      if (url.endsWith('/oauth/token')) return response(200, { access_token: 'fresh', refresh_token: 'kept' });
      if (calls.length === 2) return response(401, { error: 'expired' });
      return response(200, { jobs: [{ id: 'a-1' }] });
    },
  });
  store['agent.json'] = JSON.stringify({
    baseUrl: 'https://example.test',
    accessToken: 'stale',
    refreshToken: 'refresh',
    accessExpiresAt: 1001,
  });
  assert.deepEqual(await api.listAssessments(), [{ id: 'a-1' }]);
  assert.equal(calls[0].url, 'https://example.test/oauth/token');
  assert.equal(calls[3].headers.authorization, 'Bearer fresh');
  assert.equal(JSON.parse(store['agent.json']).refreshToken, 'kept');

  const missing = createAgentApi({ credentialsPath: 'missing.json', fileOps });
  await assert.rejects(missing.getStatus(), /not connected/);
  store['bad.json'] = JSON.stringify({ accessToken: 'x' });
  const noBase = createAgentApi({ credentialsPath: 'bad.json', fileOps });
  await assert.rejects(noBase.getStatus(), /not connected/);
});

test('API errors, non-JSON responses and every read method are handled', async () => {
  const { store, fileOps } = filesWith();
  store['agent.json'] = JSON.stringify({ baseUrl: 'https://example.test', accessToken: 'token' });
  const queue = [];
  const api = createAgentApi({
    credentialsPath: 'agent.json',
    fileOps,
    fetchImpl: async () => queue.shift(),
  });

  queue.push(response(403, { error: 'forbidden' }));
  await assert.rejects(api.getStatus(), (error) => error instanceof AgentApiError && error.message === 'forbidden' && error.status === 403);
  queue.push(response(500, 'plain failure', 'text/plain'));
  await assert.rejects(api.getStatus(), /plain failure/);
  queue.push(response(422, { message: 'message detail' }));
  await assert.rejects(api.getStatus(), /message detail/);
  queue.push(response(200, 'not json', 'text/plain'));
  await assert.rejects(api.getStatus(), /unexpected response/);

  queue.push(response(200, { assessment: { id: 'ignored' }, job: { id: 'a-1', status: 'complete' } }));
  assert.deepEqual(await api.getAssessment('a-1'), { id: 'a-1', status: 'complete' });
  queue.push(response(200, { id: 'a-1' }));
  assert.deepEqual(await api.getAssessment('a-1'), { id: 'a-1' });
  queue.push(response(200, { entries: [] }));
  assert.deepEqual(await api.getActivity('a-1'), { entries: [] });
  queue.push(response(200, { findings: [{ title: 'one' }] }));
  assert.deepEqual(await api.getFindings('a-1'), [{ title: 'one' }]);
  queue.push(response(200, { unexpected: true }));
  assert.deepEqual(await api.listAssessments(), []);
  queue.push(response(200, { unexpected: true }));
  assert.deepEqual(await api.getFindings('a-1'), []);
  queue.push(response(200, new Uint8Array([37, 80, 68, 70])));
  assert.deepEqual(await api.downloadReport('a-1', 'pdf'), new Uint8Array([37, 80, 68, 70]));
  queue.push(response(200, new Uint8Array([123, 125])));
  assert.deepEqual(await api.exportSarif('a-1'), new Uint8Array([123, 125]));
  queue.push(response(404, { error: 'missing report' }));
  await assert.rejects(api.downloadReport('a-1', 'pdf'), /missing report/);
  queue.push(response(500, 'report broken', 'text/plain'));
  await assert.rejects(api.downloadReport('a-1', 'pdf'), /report broken/);
  queue.push(response(500, 'sarif failed', 'text/plain'));
  await assert.rejects(api.exportSarif('a-1'), /sarif failed/);
  queue.push(response(200, { accepted: true }));
  const accepted = await api.authenticated('/write', { method: 'POST', body: { value: 1 } });
  assert.equal((await accepted.json()).accepted, true);
});
