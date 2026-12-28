// Who may call the worker: allowed sites, time limit and signed token
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { beforeEach, describe, mock, test } from 'node:test';
import { loadWorker, silenceLogs } from './load-worker.mjs';

silenceLogs(mock);
const worker = await loadWorker(['isAllowedOrigin', 'isTimestampValid', 'corsHeaders', 'redactUrlForLog']);

const NOW = Date.UTC(2026, 0, 15, 12, 30, 0);
const SITE = 'https://albatross.devnomadic.com';
const HOST = 'https://abuseipdb.devnomadic.workers.dev';
const DEV_KEY = 'albatross-abuseipdb-client'; // the template's fallback key; real builds replace it

const sign = (url, key = DEV_KEY) => createHmac('sha256', key).update(url.toLowerCase()).digest('base64');

// An unknown cloud provider is refused straight after the access checks, so 400 means "let in"
const LET_IN = 400;
const urlAt = (timestamp) => `${HOST}/?ipAddress=8.8.8.8&cloudProvider=nope${timestamp ? `&timestamp=${timestamp}` : ''}`;

async function call(url, { origin = SITE, userAgent = 'Mozilla/5.0', token = sign(url) } = {}) {
  const headers = { 'User-Agent': userAgent };
  if (origin) headers.Origin = origin;
  if (token) headers['Worker-Token'] = token;
  // A plain object, because Node's Request may drop headers that browsers control, such as Origin
  const response = await worker.default.fetch({ method: 'GET', url, headers: new Headers(headers) }, {});
  return response.status;
}

let fetchMock;
beforeEach(() => {
  mock.timers.reset();
  mock.timers.enable({ apis: ['Date'], now: NOW });
  fetchMock?.mock.restore();
  fetchMock = mock.method(globalThis, 'fetch', () => { throw new Error('no request expected'); });
});

describe('Request access', () => {
  const good = urlAt('202601151230');

  test('correctly signed request is let in', async () => assert.equal(await call(good), LET_IN));
  test('missing token', async () => assert.equal(await call(good, { token: '' }), 401));
  test('token signed with another key', async () => assert.equal(await call(good, { token: sign(good, 'other') }), 401));
  test('token from a different request', async () => {
    assert.equal(await call(good.replace('8.8.8.8', '1.1.1.1'), { token: sign(good) }), 401);
  });
  test('missing timestamp', async () => assert.equal(await call(urlAt()), 401));
  test('expired timestamp', async () => assert.equal(await call(urlAt('202601151227')), 401));
  test('unknown site', async () => assert.equal(await call(good, { origin: 'https://evil.example' }), 403));
  test('no site', async () => assert.equal(await call(good, { origin: '' }), 403));
  test('not a browser', async () => assert.equal(await call(good, { userAgent: 'curl/8' }), 403));
  test('public API address needs no token', async () => {
    const url = good.replace(HOST, 'https://albatross-api.devnomadic.com');
    assert.equal(await call(url, { origin: '', userAgent: 'curl/8', token: '' }), LET_IN);
  });
  test('lookalike of the public API address', async () => {
    const url = good.replace(HOST, 'https://albatross-api.devnomadic.com.evil.example');
    assert.equal(await call(url, { origin: '', userAgent: 'curl/8', token: '' }), 403);
  });
});

describe('Timestamp', () => {
  for (const [value, expected] of [
    ['202601151230', true], ['202601151228', true], ['202601151232', true], ['202601151227', false],
    ['202601151233', false], ['202501151230', false], ['20260115123', false], ['abcdefghijkl', false], ['', false], [null, false]
  ]) {
    test(`${value} is ${expected ? 'accepted' : 'refused'}`, () => assert.equal(worker.isTimestampValid(value), expected));
  }
});

describe('Allowed sites', () => {
  for (const origin of [SITE, 'https://albatross.pages.dev', 'https://my-branch.albatross-5kt.pages.dev']) {
    test(`${origin} is allowed`, () => {
      assert.equal(worker.isAllowedOrigin(origin), true);
      assert.equal(worker.corsHeaders(origin)['Access-Control-Allow-Origin'], origin);
    });
  }
  for (const origin of [
    'https://evil.example', `${SITE}.evil.example`, 'https://evilalbatross.devnomadic.com',
    'https://evil-albatross-5kt.pages.dev', 'https://devnomadic.com', 'null', ''
  ]) {
    test(`${JSON.stringify(origin)} is refused`, () => {
      assert.equal(worker.isAllowedOrigin(origin), false);
      assert.equal(worker.corsHeaders(origin)['Access-Control-Allow-Origin'], 'null');
    });
  }
});

test('scanned links are kept out of the logs', () => {
  const logged = worker.redactUrlForLog(`${HOST}/?url=https://secret.example/token&enableai=true`);
  assert.doesNotMatch(logged, /secret/);
  assert.match(logged, /enableai=true/);
});
