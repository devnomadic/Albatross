// TLS version and post-quantum results, using a pretend server instead of a real connection
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { _internal } from '../../worker/url-scanner.js';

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

/** Answers each kind of ClientHello with the given bytes */
function server({ tls13, postQuantum, older = alert(PROTOCOL_VERSION) }) {
  return () => {
    let reply;
    const answered = new Promise((resolve) => { reply = resolve; });
    return {
      opened: Promise.resolve(),
      writable: new WritableStream({
        write(chunk) {
          const hello = Buffer.from(chunk);
          const offersTls13 = hello.includes(Buffer.from([0, 43, 0, 3, 2, 3, 4]));
          const offersX25519 = hello.includes(Buffer.from([0, 0x1d]));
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
  test('ignored when the browser was sent to another host', () => {
    assert.equal(browserHeadersFor({ finalUrl: 'https://other.example/', _mainHeaders }, 'https://example.com/'), null);
  });
  test('ignored when the browser did not load a page', () => {
    assert.equal(browserHeadersFor({ success: false }, 'https://example.com/'), null);
  });
});
