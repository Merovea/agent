import { pbkdf2 } from 'node:crypto';
import { promisify } from 'node:util';

const pbkdf2Async = promisify(pbkdf2);

const DIGESTS = {
  'PBKDF2/SHA-256': 'sha256',
  'PBKDF2/SHA-384': 'sha384',
  'PBKDF2/SHA-512': 'sha512',
};

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SOLVE_TIMEOUT_MS = 30_000;
const CHECK_TIMEOUT_MS = 120_000;
const COUNTER_LIMIT = 1_000_000;
const COST_LIMIT = 2_000_000;

export class ExposureApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'ExposureApiError';
    this.status = status;
  }
}

function hexBuffer(hex) {
  return Buffer.from(hex, 'hex');
}

export function tidyDomain(raw) {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
    .replace(/\/+$/, '');
}

function readParameters(challenge) {
  const parameters = challenge?.parameters;
  if (parameters === null || typeof parameters !== 'object') {
    throw new ExposureApiError('the spam check challenge is malformed', 502);
  }
  const algorithm = DIGESTS[parameters.algorithm];
  if (algorithm === undefined) {
    throw new ExposureApiError(`unsupported spam check algorithm: ${String(parameters.algorithm)}`, 502);
  }
  const cost = parameters.cost;
  if (typeof cost !== 'number' || !Number.isInteger(cost) || cost < 1 || cost > COST_LIMIT) {
    throw new ExposureApiError('the spam check cost is out of range', 502);
  }
  const keyLength = parameters.keyLength ?? 32;
  if (typeof keyLength !== 'number' || !Number.isInteger(keyLength) || keyLength < 16) {
    throw new ExposureApiError('the spam check key length is out of range', 502);
  }
  if (typeof parameters.nonce !== 'string' || typeof parameters.salt !== 'string') {
    throw new ExposureApiError('the spam check challenge is missing its nonce or salt', 502);
  }
  if (typeof parameters.keyPrefix !== 'string' || !/^[0-9a-fA-F]+$/.test(parameters.keyPrefix)) {
    throw new ExposureApiError('the spam check challenge is missing its key prefix', 502);
  }
  return {
    algorithm,
    cost,
    keyLength,
    nonce: hexBuffer(parameters.nonce),
    salt: hexBuffer(parameters.salt),
    keyPrefix: parameters.keyPrefix.toLowerCase(),
  };
}

/**
 * Solve the proof-of-work challenge the API issues for anonymous callers.
 *
 * The counter is appended to the nonce as a big-endian uint32, and the derived
 * key must start with the signed prefix. The API verifies the solution and
 * bounds how many challenges one address may ask for, so this is a cost gate,
 * not a bypass: every rate limit on the endpoint still applies.
 */
export async function solveChallenge(challenge, options = {}) {
  const now = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? SOLVE_TIMEOUT_MS;
  const { algorithm, cost, keyLength, nonce, salt, keyPrefix } = readParameters(challenge);
  const started = now();
  const password = Buffer.alloc(nonce.length + 4);
  nonce.copy(password, 0);

  for (let counter = 0; counter < COUNTER_LIMIT; counter += 1) {
    password.writeUInt32BE(counter, nonce.length);
    const derivedKey = (
      await pbkdf2Async(password, salt, cost, keyLength, algorithm)
    ).toString('hex');
    if (derivedKey.startsWith(keyPrefix)) return { counter, derivedKey };
    if (now() - started > timeoutMs) {
      throw new ExposureApiError('the spam check took too long; try again', 504);
    }
  }
  throw new ExposureApiError('the spam check could not be solved', 504);
}

function failure(body, text, status) {
  const detail = body?.error ?? body?.message ?? (text.slice(0, 300) || `HTTP ${status}`);
  return new ExposureApiError(String(detail), status);
}

async function readJson(response) {
  const text = await response.text();
  try {
    return { body: JSON.parse(text), text };
  } catch {
    return { body: null, text };
  }
}

async function fetchCaptcha(baseUrl, fetchImpl, signal) {
  const response = await fetchImpl(`${baseUrl}/captcha/challenge?purpose=exposure`, {
    headers: { accept: 'application/json' },
    signal,
  });
  const { body, text } = await readJson(response);
  if (!response.ok || body === null) throw failure(body, text, response.status);
  return body;
}

export function normalizeEmail(raw) {
  if (raw === undefined || raw === null) return null;
  const value = String(raw).trim().toLowerCase();
  if (value === '') return null;
  if (value.length > 254 || !EMAIL_PATTERN.test(value)) {
    throw new ExposureApiError('email must be an address such as name@example.com', 400);
  }
  return value;
}

export async function runExposureCheck(request, options = {}) {
  const fetchImpl = options.fetchImpl ?? ((...args) => globalThis.fetch(...args));
  const baseUrl = String(options.baseUrl ?? '').replace(/\/+$/, '');
  if (baseUrl === '') throw new ExposureApiError('no API base URL configured', 500);

  const domain = tidyDomain(String(request.domain ?? ''));
  if (domain === '') throw new ExposureApiError('a domain is required', 400);
  const email = normalizeEmail(request.email);

  const challenge = await fetchCaptcha(baseUrl, fetchImpl, options.signal);
  const solution = await solveChallenge(challenge, options);
  const captcha = Buffer.from(JSON.stringify({ challenge, solution }), 'utf8').toString('base64');

  const response = await fetchImpl(`${baseUrl}/exposure`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ domain, ...(email === null ? {} : { email }), captcha }),
    signal: options.signal ?? AbortSignal.timeout(CHECK_TIMEOUT_MS),
  });
  const { body, text } = await readJson(response);
  if (!response.ok || body === null) throw failure(body, text, response.status);
  return body;
}
