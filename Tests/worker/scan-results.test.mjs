// How scan results are judged and scored
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { getRegistrableDomain, parseAiJson, _internal } from '../../worker/url-scanner.js';

const { analyzeSecurityHeaders, compareVersions, describeQuic, matchVulnerabilities, mergeAltSvc, postQuantumFallback, scoreFindings } = _internal;

describe('Scan score', () => {
  const score = (...severities) => scoreFindings(severities.map((severity) => ({ severity })));
  for (const [name, severities, securityScore, riskLevel] of [
    ['no findings', [], 100, 'low'],
    ['information only', ['info', 'info'], 100, 'low'],
    ['a few small issues', ['low', 'low', 'medium'], 87, 'low'],
    ['several medium issues', ['medium', 'medium', 'medium', 'medium'], 72, 'medium'],
    ['one high issue', ['high'], 85, 'high'],
    ['one critical issue', ['critical'], 70, 'critical'],
    ['many medium issues', new Array(8).fill('medium'), 44, 'high'],
    ['score never goes below zero', new Array(20).fill('high'), 0, 'critical']
  ]) {
    test(name, () => {
      const result = score(...severities);
      assert.equal(result.securityScore, securityScore);
      assert.equal(result.riskLevel, riskLevel);
    });
  }
  test('counts each severity', () => {
    assert.deepEqual(score('high', 'low', 'low').counts, { critical: 0, high: 1, medium: 0, low: 2, info: 0 });
  });
});

describe('Security headers', () => {
  const check = (name, headers, isHttps = true) =>
    analyzeSecurityHeaders(new Headers(headers), isHttps).find((h) => h.name === name)?.status;
  for (const [name, header, value, expected] of [
    ['long HSTS', 'Strict-Transport-Security', 'max-age=31536000; includeSubDomains', 'good'],
    ['short HSTS', 'Strict-Transport-Security', 'max-age=3600', 'weak'],
    ['strict CSP', 'Content-Security-Policy', "default-src 'self'", 'good'],
    ['unsafe CSP', 'Content-Security-Policy', "script-src 'unsafe-inline'", 'weak'],
    ['unsafe CSP with a nonce', 'Content-Security-Policy', "script-src 'unsafe-inline' 'nonce-abc'", 'good'],
    ['nosniff', 'X-Content-Type-Options', 'nosniff', 'good'],
    ['unsafe referrer policy', 'Referrer-Policy', 'unsafe-url', 'weak']
  ]) {
    test(name, () => assert.equal(check(header, { [header]: value }), expected));
  }
  test('missing headers', () => {
    assert.equal(check('Strict-Transport-Security', {}), 'missing');
    assert.equal(check('Content-Security-Policy', {}), 'missing');
    assert.equal(check('X-Frame-Options', {}), 'missing');
  });
  test('HSTS does not apply to plain HTTP', () => assert.equal(check('Strict-Transport-Security', {}, false), 'n/a'));
  test('CSP frame-ancestors replaces X-Frame-Options', () => {
    assert.equal(check('X-Frame-Options', { 'Content-Security-Policy': "frame-ancestors 'none'" }), 'good');
  });
  test('wildcard CORS with credentials', () => {
    assert.equal(check('Access-Control-Allow-Origin', { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true' }), 'weak');
  });
});

describe('Known vulnerable versions', () => {
  test('versions compare as numbers', () => {
    assert.ok(compareVersions('1.10.0', '1.9.0') > 0);
    assert.ok(compareVersions('3.4.1', '3.5.0') < 0);
    assert.equal(compareVersions('2.0.0', '2.0.0'), 0);
  });
  test('old jQuery is reported', () => assert.ok(matchVulnerabilities('jQuery', '3.4.1').length > 0));
  test('fixed jQuery is not', () => assert.deepEqual(matchVulnerabilities('jQuery', '3.5.0'), []));
  test('exact Apache version is critical', () => {
    assert.ok(matchVulnerabilities('Apache HTTP Server', '2.4.49').some((v) => v.severity === 'critical'));
    assert.deepEqual(matchVulnerabilities('Apache HTTP Server', '2.4.51'), []);
  });
  test('unknown version is not guessed', () => assert.deepEqual(matchVulnerabilities('jQuery', null), []));
});

describe('Post-quantum and QUIC', () => {
  test('Cloudflare with TLS 1.3 is likely, never confirmed', () => assert.equal(postQuantumFallback(true, true).status, 'likely'));
  test('Cloudflare without TLS 1.3 is unknown', () => assert.equal(postQuantumFallback(true, false).status, 'unknown'));
  test('other sites are unknown', () => assert.equal(postQuantumFallback(false, true).status, 'unknown'));
  test('QUIC from the Alt-Svc header', () => assert.equal(describeQuic({ altSvc: 'h3=":443"; ma=86400', responded: true }).status, 'advertised'));
  test('QUIC from DNS', () => assert.deepEqual(describeQuic({ dnsAlpn: ['h3', 'h2'], responded: false }).advertisedBy, ['DNS HTTPS record']));
  test('QUIC offered to the browser but not to the scanner', () => {
    const altSvc = mergeAltSvc('h2=":443"', 'h3=":443"');
    assert.equal(describeQuic({ altSvc, responded: true }).status, 'advertised');
  });
  test('the same offer is listed once', () => assert.equal(mergeAltSvc('h3=":443"', 'h3=":443"', undefined, null), 'h3=":443"'));
  test('no QUIC', () => assert.equal(describeQuic({ altSvc: 'h2=":443"', responded: true }).status, 'not-advertised'));
  test('no response is unknown', () => assert.equal(describeQuic({ responded: false }).status, 'unknown'));
});

describe('Scan helpers', () => {
  test('main domain', () => {
    assert.equal(getRegistrableDomain('a.b.example.com'), 'example.com');
    assert.equal(getRegistrableDomain('www.example.co.uk'), 'example.co.uk');
    assert.equal(getRegistrableDomain('1.1.1.1'), null);
  });
  test('AI answer with extra words around the JSON', () => {
    assert.deepEqual(parseAiJson('Here you go: {"riskLevel":"low"} Done.'), { riskLevel: 'low' });
    assert.throws(() => parseAiJson('no json here'));
  });
});
