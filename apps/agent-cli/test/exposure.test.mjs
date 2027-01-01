import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { createAgentCli, DEFAULT_BASE } from '../src/cli.mjs';
import {
  ExposureApiError,
  normalizeEmail,
  runExposureCheck,
  solveChallenge,
  tidyDomain,
} from '../src/exposure.mjs';
import { runExposureCommand } from '../src/exposure-cli.mjs';

function jsonResponse(body, status = 200) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return { ok: status >= 200 && status < 300, status, text: async () => text };
}

function fakeFetch(overrides = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith('/captcha/challenge?purpose=exposure')) {
      if (overrides.challenge !== undefined) return overrides.challenge;
      return jsonResponse(EXPOSURE_CHALLENGE);
    }
    if (url.endsWith('/exposure')) {
      if (overrides.exposure !== undefined) return overrides.exposure;
      return jsonResponse(EXPOSURE_REPORT);
    }
    return jsonResponse({ error: 'not found' }, 404);
  };
  return { calls, fetchImpl };
}

function harness({ responses = [] } = {}) {
  const queue = [...responses];
  const calls = [];
  const logs = [];
  const errors = [];
  const cli = createAgentCli({
    env: {},
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      const next = queue.shift();
      if (next === undefined) throw new Error(`unexpected fetch: ${url}`);
      return next;
    },
    platform: 'linux',
    home: '/home/tester',
    hostname: () => 'tester-box',
    now: () => 1_000_000,
    log: (line) => logs.push(line),
    logError: (line) => errors.push(line),
  });
  return { cli, calls, logs, errors };
}

const EXPOSURE_CHALLENGE = {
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

const EXPOSURE_REPORT = {
  report: {
    domain: 'example.com',
    headline: 'to_fix',
    partial: false,
    counts: { toFix: 2, unverified: 1, subdomains: 3 },
    fixFirst: [{ key: 'tls.certificate_expiry', evidence: 'expires in 9 days', verdict: 'to_fix' }],
  },
  emailed: true,
  subdomains: ['www.example.com'],
};

describe('agent CLI exposure check', () => {
  it('rejects a key prefix longer than the hash', async () => {
    const challenge = {
      parameters: { ...EXPOSURE_CHALLENGE.parameters, keyPrefix: 'a'.repeat(65) },
    };
    await assert.rejects(solveChallenge(challenge), /key prefix/);
  });

  it('runs the free check without credentials and sends the optional email', async () => {
    const { cli, calls, logs } = harness({
      responses: [jsonResponse(EXPOSURE_CHALLENGE), jsonResponse(EXPOSURE_REPORT)],
    });

    assert.equal(
      await cli.main(['exposure', 'check', 'https://Example.com/', '--email', 'Analyst@Example.test']),
      0,
    );

    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, `${DEFAULT_BASE}/captcha/challenge?purpose=exposure`);
    assert.equal(calls[0].init.headers.authorization, undefined);
    assert.ok(calls[0].init.signal instanceof AbortSignal);
    assert.equal(calls[1].url, `${DEFAULT_BASE}/exposure`);
    assert.equal(calls[1].init.method, 'POST');
    assert.equal(calls[1].init.headers.authorization, undefined);

    const body = JSON.parse(calls[1].init.body);
    assert.equal(body.domain, 'example.com');
    assert.equal(body.email, 'analyst@example.test');
    const payload = JSON.parse(Buffer.from(body.captcha, 'base64').toString('utf8'));
    assert.equal(payload.solution.counter, 7);

    assert.ok(logs.some((line) => /Exposure of example\.com/.test(line)));
    assert.ok(logs.some((line) => /To fix: 2/.test(line)));
    assert.ok(logs.some((line) => /Report emailed to analyst@example\.test/.test(line)), `logs: ${JSON.stringify(logs)}`);
  });

  it('prints the whole report as JSON on request', async () => {
    const { cli, logs } = harness({
      responses: [jsonResponse(EXPOSURE_CHALLENGE), jsonResponse(EXPOSURE_REPORT)],
    });
    assert.equal(await cli.main(['exposure', 'check', 'example.com', '--json']), 0);
    assert.deepEqual(JSON.parse(logs[0]), EXPOSURE_REPORT);
  });

  it('requires a domain', async () => {
    const { cli, errors, calls } = harness();
    assert.equal(await cli.main(['exposure', 'check']), 1);
    assert.deepEqual(errors, ['usage: merovea-agent exposure check <domain> [--email <address>]']);
    assert.equal(calls.length, 0);
  });

  it('reports a rate limit as a command failure', async () => {
    const { cli, errors } = harness({
      responses: [
        jsonResponse(EXPOSURE_CHALLENGE),
        jsonResponse({ error: 'too many checks from this address; try again in an hour' }, 429),
      ],
    });
    assert.equal(await cli.main(['exposure', 'check', 'example.com']), 1);
    assert.deepEqual(errors, ['too many checks from this address; try again in an hour']);
  });

  it('prints a partial report with the top five fixes and flattened evidence', async () => {
    const partialReport = {
      report: {
        domain: 'example.com',
        headline: 'monitoring_only',
        partial: true,
        counts: { toFix: 2, unverified: 1, subdomains: 4 },
        fixFirst: [
          { key: 'tls.certificate_expiry', evidence: 'expires in 9 days\nrenew before it lapses' },
          { key: 'dns.spf_missing' },
          { key: 'dns.dkim_missing', evidence: 'selector s1' },
          { key: 'hdr.csp_missing', evidence: 'no policy' },
          { key: 'tls.protocol_old', evidence: 'TLS 1.0 enabled' },
          { key: 'web.directory_listing', evidence: 'open /backup' },
        ],
      },
      emailed: false,
    };
    const { cli, logs } = harness({
      responses: [jsonResponse(EXPOSURE_CHALLENGE), jsonResponse(partialReport)],
    });

    assert.equal(await cli.main(['exposure', 'check', 'example.com']), 0);
    assert.ok(logs.includes('Partial: a public source did not answer, so this is not a full measurement.'));
    assert.ok(logs.includes('- tls.certificate_expiry: expires in 9 days renew before it lapses'));
    assert.ok(logs.includes('- dns.spf_missing'));
    assert.ok(logs.includes('- tls.protocol_old: TLS 1.0 enabled'));
    assert.ok(!logs.some((line) => line.includes('web.directory_listing')));
    assert.ok(!logs.some((line) => line.includes('Report emailed')));
  });

  it('reports a missing domain through the caller failure channel', async () => {
    const errors = [];
    await assert.rejects(
      runExposureCommand([], {}, {
        fetchImpl: async () => {
          throw new Error('unexpected fetch');
        },
        baseUrl: () => 'https://api.test',
        log: () => undefined,
        fail: (message) => {
          errors.push(message);
          throw new Error('usage');
        },
      }),
      /usage/,
    );
    assert.deepEqual(errors, ['usage: merovea-agent exposure check <domain> [--email <address>]']);
  });

  it('rethrows an unexpected failure from the exposure client', async () => {
    const errors = [];
    await assert.rejects(
      runExposureCommand(['check', 'example.com'], {}, {
        fetchImpl: async () => {
          throw new Error('network down');
        },
        baseUrl: () => 'https://api.test',
        log: () => undefined,
        fail: (message) => errors.push(message),
      }),
      /network down/,
    );
    assert.deepEqual(errors, []);
  });

  it('prints a minimal report without inventing fields', async () => {
    const { cli, logs } = harness({
      responses: [jsonResponse(EXPOSURE_CHALLENGE), jsonResponse({})],
    });
    assert.equal(await cli.main(['exposure', 'check', 'example.com']), 0);
    assert.ok(logs.some((line) => /Exposure of example\.com/.test(line)));
    assert.ok(logs.some((line) => /Headline: unknown/.test(line)));
    assert.ok(logs.some((line) => /To fix: 0/.test(line)));
    assert.ok(!logs.some((line) => line.includes('Fix first')));
  });

  it('flattens null and missing evidence while skipping an absent email', async () => {
    const { cli, logs } = harness({
      responses: [
        jsonResponse(EXPOSURE_CHALLENGE),
        jsonResponse({
          report: {
            fixFirst: [
              { key: 'tls.certificate_expiry', evidence: null },
              { key: 'dns.spf_missing' },
            ],
          },
          emailed: true,
        }),
      ],
    });
    assert.equal(await cli.main(['exposure', 'check', 'example.com']), 0);
    assert.ok(logs.includes('- tls.certificate_expiry'));
    assert.ok(logs.includes('- dns.spf_missing'));
    assert.ok(!logs.some((line) => line.includes('Report emailed')));
  });
});

describe('agent CLI exposure client', () => {
  it('solves a challenge and refuses malformed parameters', async () => {
    const solution = await solveChallenge(EXPOSURE_CHALLENGE);
    assert.equal(solution.counter, 7);
    const defaulted = await solveChallenge({
      parameters: { ...EXPOSURE_CHALLENGE.parameters, keyLength: undefined },
    });
    assert.equal(defaulted.counter, 7);
    await assert.rejects(solveChallenge(null), /challenge is malformed/);
    await assert.rejects(solveChallenge({}), /challenge is malformed/);
    await assert.rejects(solveChallenge({ parameters: null }), /challenge is malformed/);
    await assert.rejects(
      solveChallenge({
        parameters: { ...EXPOSURE_CHALLENGE.parameters, algorithm: 'PBKDF2/MD5' },
      }),
      /unsupported spam check algorithm/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, cost: 0 } }),
      /cost is out of range/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, cost: '1000' } }),
      /cost is out of range/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, cost: 1.5 } }),
      /cost is out of range/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, cost: 5_000_000 } }),
      /cost is out of range/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, keyLength: 8 } }),
      /key length is out of range/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, keyLength: '32' } }),
      /key length is out of range/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, nonce: 1 } }),
      /nonce or salt/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, keyPrefix: 'not-hex' } }),
      /key prefix/,
    );
    await assert.rejects(
      solveChallenge({ parameters: { ...EXPOSURE_CHALLENGE.parameters, keyPrefix: 5 } }),
      /key prefix/,
    );
    const ticks = [0, 31_000];
    await assert.rejects(
      solveChallenge(EXPOSURE_CHALLENGE, {
        now: () => ticks.shift() ?? 31_000,
        timeoutMs: 30_000,
      }),
      /took too long/,
    );
  });

  it('tidies domains and validates optional emails', () => {
    assert.equal(tidyDomain('  HTTPS://Example.COM/  '), 'example.com');
    assert.equal(tidyDomain('example.com///'), 'example.com');
    assert.equal(normalizeEmail(undefined), null);
    assert.equal(normalizeEmail(null), null);
    assert.equal(normalizeEmail('   '), null);
    assert.equal(normalizeEmail(' Analyst@Example.TEST '), 'analyst@example.test');
    assert.throws(() => normalizeEmail('not-an-address'), /email must be an address/);
    assert.throws(
      () => normalizeEmail(`${'a'.repeat(250)}@example.test`),
      /email must be an address/,
    );
  });

  it('checks a domain anonymously with an explicit signal', async () => {
    const { calls, fetchImpl } = fakeFetch();
    const signal = new AbortController().signal;
    const result = await runExposureCheck(
      { domain: 'https://Example.com/' },
      { baseUrl: 'https://api.test/', fetchImpl, signal },
    );
    assert.deepEqual(result, EXPOSURE_REPORT);
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, 'https://api.test/captcha/challenge?purpose=exposure');
    assert.equal(calls[0].init.signal, signal);
    assert.equal(calls[1].url, 'https://api.test/exposure');
    assert.equal(calls[1].init.method, 'POST');
    const body = JSON.parse(calls[1].init.body);
    assert.equal(body.domain, 'example.com');
    assert.equal(body.email, undefined);
    const payload = JSON.parse(Buffer.from(body.captcha, 'base64').toString('utf8'));
    assert.equal(payload.solution.counter, 7);
  });

  it('surfaces malformed responses and bad input', async () => {
    await assert.rejects(
      runExposureCheck({ domain: 'example.com' }, { fetchImpl: fakeFetch().fetchImpl }),
      /no API base URL/,
    );
    await assert.rejects(
      runExposureCheck({ domain: '   ' }, { baseUrl: 'https://api.test', fetchImpl: fakeFetch().fetchImpl }),
      /a domain is required/,
    );
    await assert.rejects(
      runExposureCheck({}, { baseUrl: 'https://api.test', fetchImpl: fakeFetch().fetchImpl }),
      /a domain is required/,
    );
    await assert.rejects(
      runExposureCheck(
        { domain: 'example.com', email: 'not-an-email' },
        { baseUrl: 'https://api.test', fetchImpl: fakeFetch().fetchImpl },
      ),
      /email must be an address/,
    );
    const challengeText = fakeFetch({ challenge: jsonResponse('upstream down', 503) });
    await assert.rejects(
      runExposureCheck(
        { domain: 'example.com' },
        { baseUrl: 'https://api.test', fetchImpl: challengeText.fetchImpl },
      ),
      (error) => {
        assert.ok(error instanceof ExposureApiError);
        assert.equal(error.status, 503);
        assert.match(error.message, /upstream down/);
        return true;
      },
    );
    const challengeMessage = fakeFetch({
      challenge: jsonResponse({ message: 'try later' }, 503),
    });
    await assert.rejects(
      runExposureCheck(
        { domain: 'example.com' },
        { baseUrl: 'https://api.test', fetchImpl: challengeMessage.fetchImpl },
      ),
      /try later/,
    );
    const challengeEmpty = fakeFetch({ challenge: jsonResponse('', 503) });
    await assert.rejects(
      runExposureCheck(
        { domain: 'example.com' },
        { baseUrl: 'https://api.test', fetchImpl: challengeEmpty.fetchImpl },
      ),
      /HTTP 503/,
    );
    const malformed = fakeFetch({ challenge: jsonResponse('not json', 200) });
    await assert.rejects(
      runExposureCheck(
        { domain: 'example.com' },
        { baseUrl: 'https://api.test', fetchImpl: malformed.fetchImpl },
      ),
      /not json/,
    );
    const exposureText = fakeFetch({ exposure: jsonResponse('bad gateway', 502) });
    await assert.rejects(
      runExposureCheck(
        { domain: 'example.com' },
        { baseUrl: 'https://api.test', fetchImpl: exposureText.fetchImpl },
      ),
      /bad gateway/,
    );
  });

  it('uses the global fetch and a caller signal when no implementation is passed', async () => {
    const original = globalThis.fetch;
    const calls = [];
    globalThis.fetch = async (url, init) => {
      calls.push({ url, init });
      return calls.length === 1 ? jsonResponse(EXPOSURE_CHALLENGE) : jsonResponse(EXPOSURE_REPORT);
    };
    try {
      const controller = new AbortController();
      const result = await runExposureCheck(
        { domain: 'example.com', email: null },
        { baseUrl: 'https://api.test/', signal: controller.signal },
      );
      assert.equal(result.report.domain, 'example.com');
      assert.equal(calls[0].url, 'https://api.test/captcha/challenge?purpose=exposure');
      assert.equal(calls[0].init.signal, controller.signal);
      assert.equal(calls[1].url, 'https://api.test/exposure');
      assert.equal(calls[1].init.signal, controller.signal);
    } finally {
      globalThis.fetch = original;
    }
  });
});
