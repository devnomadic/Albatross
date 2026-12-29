// TLS version and post-quantum results, using a pretend server instead of a real connection
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { runUrlScan, _internal } from '../../worker/url-scanner.js';

const { browserHeadersFor, probeTls } = _internal;

const HANDSHAKE_FAILURE = 40;
const PROTOCOL_VERSION = 70;
const X25519 = 0x001d;
const X25519MLKEM768 = 0x11ec;

const u16 = (n) => [n >> 8, n & 0xff];
const alert = (description) => [0x15, 3, 3, 0, 2, 2, description];

/** A ServerHello choosing the given TLS 1.3 key exchange group */
function serverHello(group) {
  const extensions = [...u16(43), ...u16(2), 3, 4, ...u16(51), ...u16(2), ...u16(group)];
  const body = [3, 3, ...new Array(32).fill(7), 0, 0x13, 0x01, 0, ...u16(extensions.length), ...extensions];
  return [0x16, 3, 3, ...u16(body.length + 4), 2, 0, ...u16(body.length), ...body];
}

/** Reads the extensions of a ClientHello as a map of type to data */
function clientHelloExtensions(hello) {
  let at = 5 + 4 + 2 + 32; // record header, handshake header, version, random
  at += 1 + hello[at]; // session ID
  at += 2 + hello.readUInt16BE(at); // ciphers
  at += 1 + hello[at]; // compression
  const end = at + 2 + hello.readUInt16BE(at);
  const extensions = new Map();
  for (at += 2; at < end; at += 4 + hello.readUInt16BE(at + 2)) {
    extensions.set(hello.readUInt16BE(at), hello.subarray(at + 4, at + 4 + hello.readUInt16BE(at + 2)));
  }
  return extensions;
}

/** Answers each kind of ClientHello with the given bytes */
function server({ tls13, postQuantum, older = alert(PROTOCOL_VERSION) }) {
  return () => {
    let reply;
    const answered = new Promise((resolve) => { reply = resolve; });
    return {
      opened: Promise.resolve(),
      writable: new WritableStream({
        write(chunk) {
          const extensions = clientHelloExtensions(Buffer.from(chunk));
          const offersTls13 = extensions.has(43); // supported_versions
          const groups = extensions.get(10); // supported_groups: a length, then two bytes each
          const offersX25519 = groups.subarray(2).some((_, i, list) => i % 2 === 0 && list.readUInt16BE(i) === X25519);
          reply(!offersTls13 ? older : offersX25519 ? tls13 : postQuantum);
        }
      }),
      readable: new ReadableStream({
        async start(controller) {
          controller.enqueue(Uint8Array.from(await answered));
          controller.close();
        }
      }),
      close: async () => {}
    };
  };
}

const probe = (answers) => probeTls(server(answers), 'example.com', 443);

describe('TLS 1.3 and post-quantum probes', () => {
  test('server with both', async () => {
    const tls = await probe({ tls13: serverHello(X25519), postQuantum: serverHello(X25519MLKEM768) });
    assert.equal(tls.versions.tls1_3, true);
    assert.equal(tls.postQuantum.status, 'supported');
  });

  test('TLS 1.3 without post-quantum', async () => {
    const tls = await probe({ tls13: serverHello(X25519), postQuantum: alert(HANDSHAKE_FAILURE) });
    assert.equal(tls.versions.tls1_3, true);
    assert.equal(tls.postQuantum.status, 'not-supported');
  });

  test('server that only accepts post-quantum still counts as TLS 1.3', async () => {
    const tls = await probe({ tls13: alert(HANDSHAKE_FAILURE), postQuantum: serverHello(X25519MLKEM768) });
    assert.equal(tls.postQuantum.status, 'supported');
    assert.equal(tls.versions.tls1_3, true);
    assert.equal(tls.versions.tls1_2, false);
  });

  test('both refused is unknown, because the cause is not clear', async () => {
    const tls = await probe({ tls13: alert(HANDSHAKE_FAILURE), postQuantum: alert(HANDSHAKE_FAILURE) });
    assert.equal(tls.versions.tls1_3, false);
    assert.equal(tls.postQuantum.status, 'unknown');
  });

  test('no TLS 1.3 means no post-quantum', async () => {
    const tls = await probe({ tls13: alert(PROTOCOL_VERSION), postQuantum: alert(PROTOCOL_VERSION) });
    assert.equal(tls.postQuantum.status, 'not-supported');
  });
});

describe('Browser headers', () => {
  const _mainHeaders = { 'alt-svc': 'h3=":443"' };
  test('used when the browser stayed on the same host', () => {
    assert.equal(browserHeadersFor({ finalUrl: 'https://example.com/home', _mainHeaders }, 'https://example.com/'), _mainHeaders);
  });
  test('used when the browser was upgraded to HTTPS', () => {
    assert.equal(browserHeadersFor({ finalUrl: 'https://example.com/', _mainHeaders }, 'http://example.com/'), _mainHeaders);
  });
  test('ignored when the browser was sent to another port', () => {
    assert.equal(browserHeadersFor({ finalUrl: 'https://example.com:8443/', _mainHeaders }, 'https://example.com/'), null);
  });
  test('ignored when the browser was sent to another host', () => {
    assert.equal(browserHeadersFor({ finalUrl: 'https://other.example/', _mainHeaders }, 'https://example.com/'), null);
  });
  test('ignored when the browser did not load a page', () => {
    assert.equal(browserHeadersFor({ success: false }, 'https://example.com/'), null);
  });
});

describe('TLS 1.3 evidence for sites that cannot be probed', () => {
  /** Scans a Cloudflare address whose replies all carry the given headers, without using the network */
  async function scan(t, url, reply) {
    t.mock.method(globalThis, 'fetch', async (input) => reply(String(input.url ?? input)));
    const { status, body } = await runUrlScan(url, { env: {}, screenshot: false, domainBlocklists: false });
    assert.equal(status, 200);
    return body.tls;
  }
  const http3Page = () => new Response('<html></html>', { headers: { 'alt-svc': 'h3=":443"', 'content-type': 'text/html' } });

  for (const url of ['https://104.16.132.229/', 'http://104.16.132.229/', 'https://[2606:4700::6810:84e5]/']) {
    test(`${url} offering HTTP/3`, async (t) => {
      const tls = await scan(t, url, http3Page);
      assert.match(tls.tls13Evidence, /HTTP\/3/);
      assert.equal(tls.postQuantum.status, 'likely');
    });
  }
  test('HTTP/3 on another port is not evidence', async (t) => {
    const tls = await scan(t, 'https://104.16.132.229:8443/', (url) => url.startsWith('https://104.16.132.229:8443/')
      ? new Response(null, { status: 302, headers: { location: 'https://104.16.132.229/' } })
      : http3Page());
    assert.equal(tls.tls13Evidence, undefined);
    assert.equal(tls.postQuantum.status, 'unknown');
  });
});
