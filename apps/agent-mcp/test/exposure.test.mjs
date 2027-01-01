import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  ExposureApiError,
  normalizeEmail,
  runExposureCheck,
  solveChallenge,
  tidyDomain,
} from '../src/exposure.mjs';

const CHALLENGE = {
  parameters: {
    algorithm: 'PBKDF2/SHA-256',
    cost: 1000,
    keyLength: 32,
    nonce: '0123456789abcdef0123456789abcdef',
    salt: 'fedcba9876543210fedcba9876543210',
    keyPrefix: 'dbcd8b91',
    data: { purpose: 'exposure' },
  },
  signature: 'a'.repeat(64),
};

const REPORT = {
  report: { domain: 'example.com', headline: 'to_fix', counts: { toFix: 2 } },
  emailed: false,
  subdomains: ['www.example.com'],
};

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function fakeFetch(overrides = {}) {
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    calls.push({ url, options });
    if (url.endsWith('/captcha/challenge?purpose=exposure')) {
      if (overrides.challenge !== undefined) return overrides.challenge;
      return jsonResponse(CHALLENGE);
    }
    if (url.endsWith('/exposure')) {
      if (overrides.exposure !== undefined) return overrides.exposure;
      return jsonResponse(REPORT);
    }
    return jsonResponse({ error: 'not found' }, 404);
  };
  return { calls, fetchImpl };
}

test('solves the proof-of-work challenge the API issues', async () => {
  const solution = await solveChallenge(CHALLENGE);
  assert.equal(solution.counter, 7);
  assert.match(solution.derivedKey, /^dbcd8b91[0-9a-f]{56}$/);
});

test('refuses a challenge with an unsupported algorithm or an absurd cost', async () => {
  const algorithm = {
    parameters: { ...CHALLENGE.parameters, algorithm: 'PBKDF2/MD5' },
  };
  await assert.rejects(solveChallenge(algorithm), (error) => {
    assert.ok(error instanceof ExposureApiError);
    assert.match(error.message, /unsupported spam check algorithm/);
    return true;
  });

  const cost = { parameters: { ...CHALLENGE.parameters, cost: 5_000_000 } };
  await assert.rejects(solveChallenge(cost), /cost is out of range/);

  const prefix = { parameters: { ...CHALLENGE.parameters, keyPrefix: 'a'.repeat(65) } };
  await assert.rejects(solveChallenge(prefix), /key prefix/);

  await assert.rejects(solveChallenge({}), /challenge is malformed/);
});

test('tidies what an agent passes as a domain', () => {
  assert.equal(tidyDomain('  HTTPS://Example.COM/  '), 'example.com');
  assert.equal(tidyDomain('example.com'), 'example.com');
  assert.equal(tidyDomain('https://example.com'), 'example.com');
  assert.equal(tidyDomain('example.com///'), 'example.com');
});

test('validates the optional email instead of letting the API drop it', () => {
  assert.equal(normalizeEmail(undefined), null);
  assert.equal(normalizeEmail('   '), null);
  assert.equal(normalizeEmail(' Analyst@Example.TEST '), 'analyst@example.test');
  assert.throws(() => normalizeEmail('not-an-address'), /email must be an address/);
  assert.throws(() => normalizeEmail(`${'a'.repeat(250)}@example.test`), /email must be an address/);
});

test('checks a domain anonymously and returns the report', async () => {
  const { calls, fetchImpl } = fakeFetch();
  const result = await runExposureCheck(
    { domain: 'https://Example.com/' },
    { baseUrl: 'https://api.test/', fetchImpl },
  );

  assert.deepEqual(result, REPORT);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, 'https://api.test/captcha/challenge?purpose=exposure');
  assert.equal(calls[0].options.method, undefined);
  assert.ok(calls[0].options.signal instanceof AbortSignal);
  assert.equal(calls[1].url, 'https://api.test/exposure');
  assert.equal(calls[1].options.method, 'POST');
  assert.equal(calls[1].options.headers.authorization, undefined);

  const body = JSON.parse(calls[1].options.body);
  assert.equal(body.domain, 'example.com');
  assert.equal(body.email, undefined);
  const payload = JSON.parse(Buffer.from(body.captcha, 'base64').toString('utf8'));
  assert.deepEqual(payload.challenge, CHALLENGE);
  assert.equal(payload.solution.counter, 7);
});

test('passes the optional email through when one is given', async () => {
  const { calls, fetchImpl } = fakeFetch();
  await runExposureCheck(
    { domain: 'example.com', email: 'Analyst@Example.test' },
    { baseUrl: 'https://api.test', fetchImpl },
  );
  const body = JSON.parse(calls[1].options.body);
  assert.equal(body.email, 'analyst@example.test');
});

test('surfaces a rate limit without retrying it', async () => {
  const { calls, fetchImpl } = fakeFetch({
    exposure: jsonResponse({ error: 'too many checks from this address; try again in an hour' }, 429),
  });
  await assert.rejects(
    runExposureCheck({ domain: 'example.com' }, { baseUrl: 'https://api.test', fetchImpl }),
    (error) => {
      assert.ok(error instanceof ExposureApiError);
      assert.equal(error.status, 429);
      assert.match(error.message, /too many checks from this address/);
      return true;
    },
  );
  assert.equal(calls.length, 2);
});

test('reports an unavailable spam check and a missing base URL', async () => {
  const { fetchImpl } = fakeFetch({
    challenge: jsonResponse({ error: 'the form is not available' }, 503),
  });
  await assert.rejects(
    runExposureCheck({ domain: 'example.com' }, { baseUrl: 'https://api.test', fetchImpl }),
    /the form is not available/,
  );
  await assert.rejects(runExposureCheck({ domain: 'example.com' }, { fetchImpl }), /no API base URL/);
});
