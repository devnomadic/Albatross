// Which addresses the URL scanner accepts
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  decodeScanTarget, extractScanTarget, isCloudflareIp, isIpInCidr, isPublicIp, runUrlScan, validateScanTarget
} from '../../worker/url-scanner.js';

describe('Blocked scan targets', () => {
  const blocked = {
    'loopback': 'http://127.0.0.1/',
    'loopback as one number': 'http://2130706433/',
    'loopback in hex': 'http://0x7f.1/',
    'private 10.x': 'http://10.0.0.1/',
    'private 172.16.x': 'http://172.16.0.1/',
    'private 192.168.x': 'http://192.168.1.1/',
    'carrier-grade NAT': 'http://100.64.0.1/',
    'cloud metadata service': 'http://169.254.169.254/',
    'unspecified': 'http://0.0.0.0/',
    'multicast': 'http://224.0.0.1/',
    'IPv6 loopback': 'http://[::1]/',
    'IPv6 loopback in full': 'http://[0:0:0:0:0:0:0:1]/',
    'IPv6 unique local': 'http://[fd00::1]/',
    'IPv6 link-local': 'http://[fe80::1]/',
    'IPv6 multicast': 'http://[ff02::1]/',
    'IPv4 loopback written as IPv6': 'http://[::ffff:127.0.0.1]/',
    'IPv4 metadata address written as IPv6': 'http://[::ffff:a9fe:a9fe]/',
    'IPv4-compatible IPv6': 'http://[::127.0.0.1]/',
    'NAT64': 'http://[64:ff9b::7f00:1]/',
    '6to4 holding a loopback address': 'http://[2002:7f00:1::]/',
    'localhost': 'http://localhost/',
    'localhost with a trailing dot': 'http://localhost./',
    '.local name': 'http://printer.local/',
    '.internal name': 'http://metadata.google.internal/',
    'name without a dot': 'http://intranet/',
    'credentials in the URL': 'https://user:pass@example.com/',
    'other port': 'https://example.com:22/',
    'other scheme': 'ftp://example.com/',
    'script': 'javascript:alert(1)',
    'too long': `https://example.com/${'a'.repeat(10_000)}`,
    'empty': ''
  };
  for (const [name, url] of Object.entries(blocked)) {
    test(name, () => assert.equal(validateScanTarget(url).ok, false));
  }

  test('scan stops before any request is sent', async (t) => {
    const fetchMock = t.mock.method(globalThis, 'fetch', () => assert.fail('no request expected'));
    const { status } = await runUrlScan('http://[::ffff:127.0.0.1]/', {});
    assert.equal(status, 400);
    assert.equal(fetchMock.mock.callCount(), 0);
  });
});

describe('Allowed scan targets', () => {
  for (const url of [
    'https://example.com/', 'http://example.com/path?q=1', 'https://example.com:8443/', 'https://1.1.1.1/',
    'https://172.32.0.1/', 'https://[2606:4700:4700::1111]/', 'https://[::ffff:1.1.1.1]/', 'https://[2002:101:101::]/'
  ]) {
    test(url, () => assert.equal(validateScanTarget(url).ok, true));
  }
});

describe('Public address check', () => {
  test('accepts the text form used in DNS answers', () => {
    assert.equal(isPublicIp('2606:4700::6810:84e5'), true);
    assert.equal(isPublicIp('::ffff:8.8.8.8'), true);
    assert.equal(isPublicIp('::ffff:192.168.0.1'), false);
  });
  for (const value of ['2001:db8::1', '2001:0db8::1', '1.2.3', '256.1.1.1', '2606:::1', '2606:4700', '2606::zz', '1:2:3:4:5:6:7:8:9', '', null]) {
    test(`rejects ${JSON.stringify(value)}`, () => assert.equal(isPublicIp(value), false));
  }
});

describe('Scanner IP ranges', () => {
  for (const [ip, cidr, expected] of [
    ['104.16.0.1', '104.16.0.0/13', true], ['104.24.0.1', '104.16.0.0/13', false],
    ['2606:4700::1', '2606:4700::/32', true], ['2606:4701::1', '2606:4700::/32', false],
    ['1.1.1.1', '2606:4700::/32', false], ['1.1.1.1', '0.0.0.0/0', true]
  ]) {
    test(`${ip} in ${cidr} is ${expected}`, () => assert.equal(isIpInCidr(ip, cidr), expected));
  }
  test('recognises Cloudflare addresses', () => {
    assert.equal(isCloudflareIp('104.16.132.229'), true);
    assert.equal(isCloudflareIp('2606:4700::6810:84e5'), true);
    assert.equal(isCloudflareIp('140.82.121.4'), false);
  });
});

describe('Scan target encodings', () => {
  const url = 'https://example.com/a?b=c';
  const encodings = {
    plain: url,
    percent: encodeURIComponent(url),
    base64url: Buffer.from(url).toString('base64url'),
    hex: Buffer.from(url).toString('hex')
  };
  for (const [encoding, value] of Object.entries(encodings)) {
    test(encoding, () => assert.deepEqual(decodeScanTarget(value), { ok: true, url, encoding }));
  }
  test('rejects text that is not a URL', () => assert.equal(decodeScanTarget('8.8.8.8').ok, false));
  test('finds the target in the request', () => {
    const find = (query) => extractScanTarget(new URL(`https://api.example/?${query}`));
    assert.equal(find('URL=https://example.com').param, 'url');
    assert.equal(find(`ipaddress=${encodings.base64url}`).param, 'ipaddress');
    assert.equal(find('ipaddress=8.8.8.8'), null);
  });
});
