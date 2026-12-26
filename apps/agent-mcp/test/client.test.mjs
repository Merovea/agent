import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createAgentApi } from '../src/client.mjs';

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
