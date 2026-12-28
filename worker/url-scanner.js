/**
 * Albatross URL Scanner
 *
 * Passive security reconnaissance of a single URL, run from a Cloudflare Worker.
 * Collects:
 *   - Target decoding (base64 / base64url / percent-encoded / hex / plain) and SSRF guards
 *   - Redirect chain (manual hop-by-hop following, downgrade + cross-domain detection)
 *   - HTTP protocol support (HTTP/1.1, HTTP/2 via TLS ALPN + DNS HTTPS record, HTTP/3 via Alt-Svc + DNS HTTPS record)
 *   - TLS protocol support (raw ClientHello probes for TLS 1.0 / 1.1 / 1.2 / 1.3) and leaf certificate details
 *   - Post-quantum key exchange support (from the rendering browser's connection and a ClientHello probe)
 *   - Domain registration data (RDAP: creation/expiry date, registrar, age)
 *   - DNS (A/AAAA/CNAME/NS/MX/CAA/HTTPS, SPF, DMARC, DNSSEC)
 *   - Hosting network (ASN via Cloudflare Radar, abuse score via AbuseIPDB) and CDN detection
 *   - Domain blocklists (HaGeZi threat intelligence / fake / pop-up ad lists) for the target,
 *     every redirect hop and every host the rendered page contacted
 *   - Technology fingerprinting (frameworks, libraries, server software + versions) matched
 *     against a small static table of known-vulnerable / end-of-life versions
 *   - Security headers, cookie flags, Subresource Integrity, mixed content, security.txt
 *   - A screenshot of the rendered page (Cloudflare Browser Rendering)
 *
 * Runtime-specific dependencies (cloudflare:sockets `connect`, @cloudflare/puppeteer) are
 * injected by the caller so this module can also be exercised under plain Node.js.
 */

import { loadBlocklists, checkDomainBlocklists } from './domain-blocklists.js';

export const SCAN_LIMITS = {
  maxRedirects: 10,
  maxBodyBytes: 1_000_000,
  fetchTimeoutMs: 10_000,
  redirectBudgetMs: 25_000,
  maxScriptBodies: 60,
  maxOffDomainDomains: 80,
  maxOffDomainScripts: 80,
  tlsTimeoutMs: 6_000,
  screenshotTimeoutMs: 20_000,
  maxUrlLength: 2048,
  maxIpLookups: 4
};

const SCANNER_USER_AGENT = 'Mozilla/5.0 (compatible; AlbatrossURLScanner/1.0; +https://albatross.devnomadic.com)';
const ALLOWED_PORTS = new Set(['', '80', '443', '8080', '8443']);
const DOH_URL = 'https://cloudflare-dns.com/dns-query';
const RDAP_BOOTSTRAP_URL = 'https://rdap.org/domain/';

// ---------------------------------------------------------------------------
// Target extraction / decoding / validation
// ---------------------------------------------------------------------------

/**
 * Finds a URL-scan target in the request's ORIGINAL (case-preserved) query string.
 * The main worker lowercases the request URL for HMAC + parameter parsing, which would
 * corrupt base64, so this must be called with the untouched URL.
 *
 * Looks at the dedicated `url` / `scanurl` / `target` parameters first, then checks
 * whether the `ipaddress` parameter actually contains an (optionally encoded) URL.
 *
 * @param {URL} originalUrl - The request URL with original casing
 * @returns {{ raw: string, param: string } | null}
 */
export function extractScanTarget(originalUrl) {
  const byLowerKey = new Map();
  for (const [key, value] of originalUrl.searchParams) {
    const lower = key.toLowerCase();
    if (!byLowerKey.has(lower)) byLowerKey.set(lower, value);
  }

  for (const key of ['url', 'scanurl', 'target']) {
    const value = byLowerKey.get(key);
    if (value && value.trim()) return { raw: value.trim(), param: key };
  }

  // Auto-detect: an encoded or plain URL supplied in the ipaddress field
  const ipValue = byLowerKey.get('ipaddress');
  if (ipValue && decodeScanTarget(ipValue).ok) {
    return { raw: ipValue.trim(), param: 'ipaddress' };
  }

  return null;
}

/**
 * Detects the encoding of a URL-scan target and decodes it.
 * Supported: plain URL, percent-encoded URL, base64, base64url, hex.
 *
 * @param {string} raw
 * @returns {{ ok: boolean, url?: string, encoding?: string, error?: string }}
 */
export function decodeScanTarget(raw) {
  const value = (raw || '').trim();
  if (!value) return { ok: false, error: 'Empty URL' };
  if (value.length > SCAN_LIMITS.maxUrlLength * 2) return { ok: false, error: 'URL is too long' };

  const looksLikeUrl = (s) => /^https?:\/\/[^\s]+$/i.test(s);

  if (looksLikeUrl(value)) return { ok: true, url: value, encoding: 'plain' };

  if (/^https?%3a%2f%2f/i.test(value)) {
    try {
      const decoded = decodeURIComponent(value);
      if (looksLikeUrl(decoded)) return { ok: true, url: decoded, encoding: 'percent' };
    } catch { /* fall through */ }
  }

  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) {
    try {
      const isUrlSafe = /[-_]/.test(value);
      let b64 = value.replace(/-/g, '+').replace(/_/g, '/');
      while (b64.length % 4 !== 0) b64 += '=';
      const binary = atob(b64);
      const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes).trim();
      if (looksLikeUrl(decoded)) {
        return { ok: true, url: decoded, encoding: isUrlSafe || !value.endsWith('=') ? 'base64url' : 'base64' };
      }
    } catch { /* fall through */ }
  }

  if (/^(?:[0-9a-f]{2})+$/i.test(value)) {
    try {
      const bytes = new Uint8Array(value.match(/../g).map((h) => Number.parseInt(h, 16)));
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes).trim();
      if (looksLikeUrl(decoded)) return { ok: true, url: decoded, encoding: 'hex' };
    } catch { /* fall through */ }
  }

  return { ok: false, error: 'Value is not an http(s) URL or a base64/base64url/hex/percent-encoded http(s) URL' };
}

/**
 * Validates and normalizes a scan target. Blocks non-http(s) schemes, credentials in URL,
 * unusual ports, local hostnames and private / reserved IP literals.
 *
 * @param {string} urlString
 * @returns {{ ok: boolean, url?: URL, error?: string }}
 */
export function validateScanTarget(urlString) {
  if (!urlString || urlString.length > SCAN_LIMITS.maxUrlLength) {
    return { ok: false, error: `URL must be between 1 and ${SCAN_LIMITS.maxUrlLength} characters` };
  }

  let url;
  try {
    url = new URL(urlString);
  } catch {
    return { ok: false, error: 'Malformed URL' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs can be scanned' };
  }
  if (url.username || url.password) {
    return { ok: false, error: 'URLs containing credentials are not allowed' };
  }
  if (!ALLOWED_PORTS.has(url.port)) {
    return { ok: false, error: 'Only ports 80, 443, 8080 and 8443 are allowed' };
  }

  const hostCheck = checkHostAllowed(url.hostname);
  if (!hostCheck.ok) return hostCheck;

  if (!url.hostname.includes('.') && !isIpLiteral(url.hostname)) {
    return { ok: false, error: 'Hostname must be a fully qualified domain name' };
  }

  return { ok: true, url };
}

function checkHostAllowed(hostname) {
  const host = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return { ok: false, error: 'Missing hostname' };

  if (host === 'localhost' || /\.(localhost|local|internal|intranet|lan|home|corp|arpa)$/.test(host)) {
    return { ok: false, error: 'Local / internal hostnames are not allowed' };
  }
  if (isIpLiteral(host) && !isPublicIp(host)) {
    return { ok: false, error: 'Private, loopback and reserved IP addresses are not allowed' };
  }
  return { ok: true };
}

export function isIpLiteral(host) {
  const h = (host || '').replace(/^\[|\]$/g, '');
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':');
}

/**
 * Returns true when an IPv4/IPv6 address is publicly routable.
 */
export function isPublicIp(ip) {
  const addr = (ip || '').replace(/^\[|\]$/g, '').toLowerCase();

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(addr)) {
    const o = addr.split('.').map(Number);
    if (o.some((n) => n > 255)) return false;
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return false;
    if (o[0] === 100 && (o[1] & 0xc0) === 64) return false; // CGNAT
    if (o[0] === 169 && o[1] === 254) return false;
    if (o[0] === 172 && (o[1] & 0xf0) === 16) return false;
    if (o[0] === 192 && o[1] === 0 && (o[2] === 0 || o[2] === 2)) return false;
    if (o[0] === 192 && o[1] === 88 && o[2] === 99) return false;
    if (o[0] === 192 && o[1] === 168) return false;
    if (o[0] === 198 && (o[1] & 0xfe) === 18) return false;
    if (o[0] === 198 && o[1] === 51 && o[2] === 100) return false;
    if (o[0] === 203 && o[1] === 0 && o[2] === 113) return false;
    if (o[0] >= 224) return false; // multicast + reserved + broadcast
    return true;
  }

  if (addr.includes(':')) {
    if (addr === '::' || addr === '::1') return false;
    if (/^::ffff:/.test(addr)) return isPublicIp(addr.substring(7));
    if (/^fe[89ab]/.test(addr)) return false; // link-local fe80::/10
    if (/^f[cd]/.test(addr)) return false; // unique local fc00::/7
    if (/^ff/.test(addr)) return false; // multicast
    if (/^2001:0?db8:/.test(addr)) return false; // documentation
    if (/^64:ff9b:/.test(addr)) return false; // NAT64
    return true;
  }

  return false;
}

/**
 * Best-effort registrable domain ("eTLD+1") without a full Public Suffix List.
 */
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.nz', 'org.nz', 'net.nz', 'govt.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.za', 'org.za', 'gov.za',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.mx', 'org.mx', 'gob.mx',
  'co.in', 'net.in', 'org.in', 'gov.in',
  'com.sg', 'edu.sg', 'gov.sg', 'com.hk', 'org.hk',
  'co.kr', 'or.kr', 'com.tr', 'com.ar', 'co.il', 'org.il',
  'com.tw', 'org.tw', 'com.my', 'co.id', 'com.ph', 'com.vn', 'com.pk',
  'com.ng', 'com.eg', 'com.sa', 'com.ua', 'co.th', 'in.th'
]);

export function getRegistrableDomain(hostname) {
  const host = (hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host || isIpLiteral(host)) return null;
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join('.');
  return MULTI_PART_SUFFIXES.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------

async function fetchWithTimeout(url, init = {}, timeoutMs = SCAN_LIMITS.fetchTimeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error(`Timed out after ${timeoutMs}ms`)), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readBodyLimited(response, maxBytes = SCAN_LIMITS.maxBodyBytes) {
  if (!response.body) return { text: '', truncated: false, bytes: 0 };
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
      if (total >= maxBytes) {
        truncated = true;
        break;
      }
    }
  } finally {
    try { await reader.cancel(); } catch { /* ignore */ }
  }
  const merged = concatBytes(...chunks).subarray(0, maxBytes);
  return { text: new TextDecoder('utf-8').decode(merged), truncated, bytes: merged.length };
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function compareVersions(a, b) {
  const pa = String(a).split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = String(b).split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function daysBetween(from, to) {
  return Math.floor((to.getTime() - from.getTime()) / 86_400_000);
}

function safeHost(urlString) {
  try {
    return new URL(urlString).hostname.toLowerCase();
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// DNS over HTTPS
// ---------------------------------------------------------------------------

async function dohQuery(name, type) {
  try {
    const res = await fetchWithTimeout(`${DOH_URL}?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { Accept: 'application/dns-json' }
    }, 5000);
    if (!res.ok) return { ok: false, error: `DoH HTTP ${res.status}` };
    const json = await res.json();
    return {
      ok: true,
      status: json.Status,
      authenticated: json.AD === true,
      answers: (json.Answer || []).map((a) => ({ name: a.name, type: a.type, ttl: a.TTL, data: a.data }))
    };
  } catch (error) {
    return { ok: false, error: error.message };
  }
}

const DNS_TYPE_CODES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, HTTPS: 65, CAA: 257 };

async function collectDns(hostname, registrableDomain) {
  if (isIpLiteral(hostname)) {
    return { skipped: true, reason: 'Target is an IP address', a: [], aaaa: [], cname: [] };
  }

  const [a, aaaa, cname, https, ns, mx, txt, caa, dmarc] = await Promise.all([
    dohQuery(hostname, 'A'),
    dohQuery(hostname, 'AAAA'),
    dohQuery(hostname, 'CNAME'),
    dohQuery(hostname, 'HTTPS'),
    dohQuery(registrableDomain || hostname, 'NS'),
    dohQuery(registrableDomain || hostname, 'MX'),
    dohQuery(registrableDomain || hostname, 'TXT'),
    dohQuery(registrableDomain || hostname, 'CAA'),
    dohQuery(`_dmarc.${registrableDomain || hostname}`, 'TXT')
  ]);

  const pick = (result, typeCode) => (result.ok ? result.answers.filter((x) => x.type === typeCode).map((x) => x.data) : []);
  const unquote = (s) => s.replace(/^"|"$/g, '').replace(/"\s*"/g, '');

  // CNAME chain: the A/AAAA answer section also contains CNAMEs that were followed
  const cnameChain = [...new Set([
    ...pick(cname, DNS_TYPE_CODES.CNAME),
    ...pick(a, DNS_TYPE_CODES.CNAME),
    ...pick(aaaa, DNS_TYPE_CODES.CNAME)
  ].map((c) => c.replace(/\.$/, '').toLowerCase()))];

  const txtRecords = pick(txt, DNS_TYPE_CODES.TXT).map(unquote);
  const spf = txtRecords.find((t) => /^v=spf1/i.test(t)) || null;
  const dmarcRecord = pick(dmarc, DNS_TYPE_CODES.TXT).map(unquote).find((t) => /^v=DMARC1/i.test(t)) || null;

  const httpsRecords = pick(https, DNS_TYPE_CODES.HTTPS);
  const alpn = [...new Set(httpsRecords.flatMap((rec) => {
    const m = /alpn="?([^"\s]+)"?/i.exec(rec);
    return m ? m[1].split(',') : [];
  }))];

  return {
    skipped: false,
    a: pick(a, DNS_TYPE_CODES.A),
    aaaa: pick(aaaa, DNS_TYPE_CODES.AAAA),
    cname: cnameChain,
    ns: pick(ns, DNS_TYPE_CODES.NS).map((n) => n.replace(/\.$/, '')),
    mx: pick(mx, DNS_TYPE_CODES.MX),
    caa: pick(caa, DNS_TYPE_CODES.CAA),
    httpsRecord: httpsRecords,
    httpsRecordAlpn: alpn,
    spf,
    dmarc: dmarcRecord,
    dnssec: a.ok ? a.authenticated : null,
    errors: [a, aaaa, ns].filter((r) => !r.ok).map((r) => r.error)
  };
}

// ---------------------------------------------------------------------------
// RDAP domain registration
// ---------------------------------------------------------------------------

const IANA_RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const RDAP_CACHE_TTL_SECONDS = 6 * 3600;
let rdapBootstrapCache = null; // { loadedAt, map: Map<tld, baseUrl> } - per isolate

/**
 * Resolve the authoritative RDAP server for a TLD from the IANA bootstrap registry (RFC 9224).
 * Querying the registry directly avoids the shared rdap.org redirector, which rate-limits
 * heavily when many Cloudflare Workers share the same egress IPs.
 */
async function getRdapBaseUrl(domain) {
  const tld = domain.split('.').pop().toLowerCase();
  if (!rdapBootstrapCache || Date.now() - rdapBootstrapCache.loadedAt > 24 * 3600 * 1000) {
    try {
      const res = await fetchWithTimeout(IANA_RDAP_BOOTSTRAP_URL, {
        headers: { Accept: 'application/json', 'User-Agent': SCANNER_USER_AGENT },
        cf: { cacheTtl: 86400, cacheEverything: true }
      }, 5000);
      if (res.ok) {
        const json = await res.json();
        const map = new Map();
        for (const [tlds, urls] of json.services || []) {
          const base = (urls || []).find((u) => u.startsWith('https://')) || urls?.[0];
          for (const t of tlds) if (base) map.set(t.toLowerCase(), base.endsWith('/') ? base : `${base}/`);
        }
        rdapBootstrapCache = { loadedAt: Date.now(), map };
      }
    } catch { /* fall back to rdap.org */ }
  }
  return rdapBootstrapCache?.map.get(tld) || null;
}

async function fetchRdap(url) {
  const init = {
    headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': SCANNER_USER_AGENT },
    redirect: 'follow',
    cf: { cacheTtl: RDAP_CACHE_TTL_SECONDS, cacheEverything: true }
  };
  let res = await fetchWithTimeout(url, init, 8000);
  if (res.status === 429 || res.status === 503) {
    // One retry, honouring a short Retry-After
    const retryAfter = Number.parseInt(res.headers.get('retry-after') || '', 10);
    const waitMs = Number.isFinite(retryAfter) ? Math.min(retryAfter * 1000, 3000) : 1500;
    try { await res.body?.cancel(); } catch { /* ignore */ }
    await new Promise((r) => setTimeout(r, waitMs));
    res = await fetchWithTimeout(url, init, 8000);
  }
  return res;
}

function rdapHttpError(status, server) {
  if (status === 429) return `RDAP lookup was rate-limited by ${server} (HTTP 429). Try again in a few minutes.`;
  if (status === 404) return `Domain not found in the registry's RDAP service (${server})`;
  return `RDAP lookup failed: HTTP ${status} from ${server}`;
}

function parseRdapResponse(json, domain, sourceUrl) {
  const eventDate = (action) => json.events?.find((e) => e.eventAction === action)?.eventDate || null;
  const created = eventDate('registration');
  const expires = eventDate('expiration');
  const updated = eventDate('last changed');

  // RFC 9537 redaction markers (e.g. auDA withholds registration and expiry dates for all .au names)
  const redactedTypes = (json.redacted || []).map((r) => `${r.name?.type || ''} ${r.name?.description || ''} ${r.prePath || ''}`.toLowerCase());
  const registrationRedacted = !created && redactedTypes.some((t) => t.includes('registration'));
  const expirationRedacted = !expires && redactedTypes.some((t) => t.includes('expiration'));

  const registrarEntity = (json.entities || []).find((e) => (e.roles || []).includes('registrar'));
  const vcardFn = registrarEntity?.vcardArray?.[1]?.find((f) => f[0] === 'fn')?.[3] || null;

  const now = new Date();
  const createdDate = created ? new Date(created) : null;
  const expiresDate = expires ? new Date(expires) : null;
  const tld = domain.split('.').pop();

  return {
    success: true,
    domain: json.ldhName?.toLowerCase() || domain,
    created,
    expires,
    updated,
    ageDays: createdDate && !Number.isNaN(createdDate.getTime()) ? daysBetween(createdDate, now) : null,
    daysUntilExpiry: expiresDate && !Number.isNaN(expiresDate.getTime()) ? daysBetween(now, expiresDate) : null,
    registrationDateRedacted: registrationRedacted,
    expirationDateRedacted: expirationRedacted,
    note: registrationRedacted
      ? `The .${tld} registry does not publish registration or expiry dates (redacted under registry policy), so domain age cannot be determined.`
      : (!created ? 'The registry did not return a registration date.' : null),
    registrar: vcardFn,
    status: json.status || [],
    nameservers: (json.nameservers || []).map((n) => n.ldhName?.toLowerCase().replace(/\.$/, '')).filter(Boolean),
    source: sourceUrl,
    method: 'rdap'
  };
}

async function rdapQuery(url) {
  const server = new URL(url).hostname;
  try {
    const res = await fetchRdap(url);
    if (!res.ok) {
      try { await res.body?.cancel(); } catch { /* ignore */ }
      return { ok: false, status: res.status, server, error: rdapHttpError(res.status, server) };
    }
    return { ok: true, json: await res.json(), url: res.url || url, server };
  } catch (error) {
    return { ok: false, status: null, server, error: `RDAP lookup at ${server} failed: ${error.message}` };
  }
}

// ---------------------------------------------------------------------------
// WHOIS (port 43) fallback for TLDs without RDAP (.io, .de, .nz, .jp, .co, .cn, .eu ...)
// ---------------------------------------------------------------------------

const whoisServerCache = new Map(); // tld -> server | null (per isolate)

async function whoisQuery(connect, server, query, timeoutMs = 6000) {
  let socket;
  let timer;
  const run = (async () => {
    socket = connect({ hostname: server, port: 43 }, { secureTransport: 'off', allowHalfOpen: true });
    if (socket.opened) await socket.opened;
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(`${query}\r\n`));
    writer.releaseLock();
    const reader = socket.readable.getReader();
    const chunks = [];
    let total = 0;
    while (total < 65_536) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
    try { reader.releaseLock(); } catch { /* ignore */ }
    return new TextDecoder('utf-8').decode(concatBytes(...chunks));
  })();
  const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`no response from ${server} within ${timeoutMs / 1000}s`)), timeoutMs); });
  try {
    return await Promise.race([run, timeout]);
  } finally {
    clearTimeout(timer);
    try { await socket?.close(); } catch { /* ignore */ }
  }
}

async function getWhoisServer(connect, tld) {
  if (whoisServerCache.has(tld)) return whoisServerCache.get(tld);
  let server = null;
  try {
    const text = await whoisQuery(connect, 'whois.iana.org', tld, 5000);
    server = /^whois:\s*(\S+)/im.exec(text)?.[1]?.toLowerCase() || null;
  } catch { /* leave null */ }
  whoisServerCache.set(tld, server);
  return server;
}

const WHOIS_QUERY_FORMATS = {
  'whois.denic.de': (d) => `-T dn,ace ${d}`,
  'whois.jprs.jp': (d) => `${d}/e`
};

// Optional "a. " item prefix used by JPRS (.jp); bracketed labels are also JPRS style
const WHOIS_PREFIX = String.raw`^[ \t]*(?:[a-z]\.[ \t]*)?`;
const whoisField = (labels) => new RegExp(`${WHOIS_PREFIX}(?:${labels})\\s*(?::[ \\t]*)?(\\S.*)$`, 'im');
const WHOIS_FIELD_PATTERNS = {
  created: whoisField(String.raw`Creation Date|Created On|Created|created|Registered on|Registered|Registration Time|Registration Date|Domain Registration Date|domain_dateregistered|Domain Create Date|\[Created on\]|\[Registered Date\]|\[登録年月日\]`),
  expires: whoisField(String.raw`Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|Expiration Time|Expires On|Expires|expire|paid-till|domain_datebilleduntil|Renewal Date|\[Expires on\]|\[有効期限\]|\[State\]\s+Connected\s*\(`),
  updated: whoisField(String.raw`Updated Date|Last Updated|Last Modified|Changed|changed|last-update|domain_datelastmodified|\[Last Updated\]|\[Last Update\]|\[最終更新\]`),
  registrar: /^[ \t]*(?:Registrar|Sponsoring Registrar|registrar|Registrar Name|domain_registrar)[ \t]*:[ \t]*(?:\r?\n\s*Name:[ \t]*)?(\S.*)$/im
};

function parseWhoisDate(value) {
  if (!value) return null;
  const cleaned = value.trim().replace(/\)$/, '').trim().replace(/\((?:JST|UTC|GMT)\)?$/i, '').replace(/^(\d{4})\/(\d{2})\/(\d{2})/, '$1-$2-$3').trim();
  const t = Date.parse(cleaned);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

async function lookupWhois(domain, connect) {
  const tld = domain.split('.').pop().toLowerCase();
  const server = await getWhoisServer(connect, tld);
  if (!server) return { ok: false, server: 'whois.iana.org', error: `no WHOIS server found for .${tld}` };
  let text;
  try {
    text = await whoisQuery(connect, server, (WHOIS_QUERY_FORMATS[server] || ((d) => d))(domain));
  } catch (error) {
    return { ok: false, server, error: `WHOIS ${server} failed: ${describeTlsProbeError(error.message, 43)}` };
  }
  if (/no match|not found|no data found|no entries found|status:\s*(free|available)|is free|object does not exist|no object found/i.test(text) && !WHOIS_FIELD_PATTERNS.registrar.test(text)) {
    return { ok: false, notFound: true, server, error: `Domain not found in WHOIS (${server})` };
  }
  const field = (k) => WHOIS_FIELD_PATTERNS[k].exec(text)?.[1].trim() || null;
  const created = parseWhoisDate(field('created'));
  const expires = parseWhoisDate(field('expires'));
  const updated = parseWhoisDate(field('updated'));
  const registrar = field('registrar');
  if (!created && !expires && !registrar && !updated) {
    return { ok: false, server, error: `WHOIS ${server} returned no parsable registration data` };
  }
  const now = new Date();
  return {
    ok: true,
    result: {
      success: true,
      domain,
      created,
      expires,
      updated,
      ageDays: created ? daysBetween(new Date(created), now) : null,
      daysUntilExpiry: expires ? daysBetween(now, new Date(expires)) : null,
      registrationDateRedacted: false,
      expirationDateRedacted: false,
      note: created ? null : `The .${tld} WHOIS service (${server}) does not publish a registration date, so domain age cannot be determined.`,
      registrar: registrar && !/^(not disclosed|redacted)/i.test(registrar) ? registrar.replace(/^Name:\s*/i, '') : null,
      status: [],
      nameservers: [...text.matchAll(/^[ \t]*(?:[a-z]\.[ \t]*)?(?:Name Server|nserver|Nameserver|\[Name Server\])\s*(?::[ \t]*)?([a-z0-9.-]+\.[a-z]{2,})/gim)].map((m) => m[1].toLowerCase()).slice(0, 8),
      source: `whois://${server}`,
      method: 'whois'
    }
  };
}

/**
 * Domain registration lookup: the registry's own RDAP service (from the IANA bootstrap), then the
 * registry's WHOIS server over port 43, then rdap.org as a last resort. rdap.org is avoided where
 * possible because it rate-limits the shared egress IPs that Cloudflare Workers use.
 */
async function lookupRdap(domain, { connect } = {}) {
  if (!domain) return { success: false, error: 'No registrable domain (IP address target)' };
  const tried = [];
  try {
    const registryBase = await getRdapBaseUrl(domain);
    if (registryBase) {
      const r = await rdapQuery(`${registryBase}domain/${encodeURIComponent(domain)}`);
      if (r.ok) return parseRdapResponse(r.json, domain, r.url);
      tried.push(r);
      if (r.status === 404) return { success: false, error: r.error, attempts: tried.map((t) => t.error) };
    } else {
      tried.push({ error: `.${domain.split('.').pop()} has no RDAP service registered with IANA` });
    }

    if (connect) {
      const w = await lookupWhois(domain, connect);
      if (w.ok) return w.result;
      tried.push(w);
      if (w.notFound) return { success: false, error: w.error, attempts: tried.map((t) => t.error) };
    }

    const fallback = await rdapQuery(`${RDAP_BOOTSTRAP_URL}${encodeURIComponent(domain)}`);
    if (fallback.ok) return parseRdapResponse(fallback.json, domain, fallback.url);
    tried.push(fallback);

    return {
      success: false,
      error: `Registration lookup failed. ${tried.map((t) => t.error).join('; ')}`,
      attempts: tried.map((t) => t.error)
    };
  } catch (error) {
    return { success: false, error: `Registration lookup failed: ${error.message}`, attempts: tried.map((t) => t.error) };
  }
}

// ---------------------------------------------------------------------------
// HTTP: redirect chain + main page fetch
// ---------------------------------------------------------------------------

async function followRedirects(startUrl) {
  const chain = [];
  const seen = new Set();
  const deadline = Date.now() + SCAN_LIMITS.redirectBudgetMs;
  let current = startUrl;

  for (let hop = 0; hop <= SCAN_LIMITS.maxRedirects; hop++) {
    if (Date.now() > deadline) {
      return { chain, finalUrl: current, response: null, error: `Redirect chain exceeded ${SCAN_LIMITS.redirectBudgetMs / 1000}s time budget` };
    }
    const validation = validateScanTarget(current);
    if (!validation.ok) {
      return { chain, finalUrl: current, response: null, error: `Redirect blocked: ${validation.error}` };
    }
    if (seen.has(current)) {
      return { chain, finalUrl: current, response: null, error: 'Redirect loop detected' };
    }
    seen.add(current);

    const started = Date.now();
    let res;
    try {
      res = await fetchWithTimeout(current, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': SCANNER_USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.8'
        }
      });
    } catch (error) {
      return { chain, finalUrl: current, response: null, error: `Request failed: ${error.message}` };
    }

    const location = res.headers.get('location');
    const isRedirect = res.status >= 300 && res.status < 400 && location;
    const entry = {
      url: current,
      statusCode: res.status,
      statusText: res.statusText,
      server: res.headers.get('server'),
      timeMs: Date.now() - started
    };
    const hopCookies = getSetCookies(res.headers);
    if (hopCookies.length) {
      Object.defineProperty(entry, '_setCookies', { value: hopCookies, enumerable: false });
      entry.cookiesSet = hopCookies.length;
    }

    if (!isRedirect) {
      chain.push(entry);
      return { chain, finalUrl: current, response: res, error: null };
    }

    let next;
    try {
      next = new URL(location, current).href;
    } catch {
      chain.push({ ...entry, location });
      return { chain, finalUrl: current, response: res, error: `Invalid redirect location: ${location}` };
    }

    entry.location = next;
    entry.httpsDowngrade = current.startsWith('https:') && next.startsWith('http:');
    entry.crossDomain = getRegistrableDomain(safeHost(current)) !== getRegistrableDomain(safeHost(next));
    chain.push(entry);
    try { await res.body?.cancel(); } catch { /* ignore */ }
    current = next;
  }

  return { chain, finalUrl: current, response: null, error: `Too many redirects (> ${SCAN_LIMITS.maxRedirects})` };
}

/**
 * Checks whether plain http:// on the target host redirects to https://
 */
async function checkHttpsEnforcement(hostname) {
  try {
    const res = await fetchWithTimeout(`http://${hostname}/`, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'User-Agent': SCANNER_USER_AGENT }
    }, 6000);
    try { await res.body?.cancel(); } catch { /* ignore */ }
    const location = res.headers.get('location') || '';
    return {
      checked: true,
      statusCode: res.status,
      location: location || null,
      enforced: res.status >= 300 && res.status < 400 && /^https:\/\//i.test(new URL(location || '/', `http://${hostname}/`).href)
    };
  } catch (error) {
    return { checked: false, error: error.message };
  }
}

async function checkSecurityTxt(origin) {
  try {
    const url = `${origin}/.well-known/security.txt`;
    const res = await fetchWithTimeout(url, { headers: { 'User-Agent': SCANNER_USER_AGENT } }, 5000);
    const { text } = await readBodyLimited(res, 32_768);
    const present = res.ok && /^[ \t]*(contact|expires|policy)[ \t]*:/im.test(text);
    return { present, url, statusCode: res.status };
  } catch (error) {
    return { present: false, error: error.message };
  }
}

// ---------------------------------------------------------------------------
// Header analysis
// ---------------------------------------------------------------------------

const INTERESTING_HEADERS = [
  'server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'via', 'x-cache',
  'cf-ray', 'cf-cache-status', 'x-amz-cf-id', 'x-amz-cf-pop', 'x-served-by', 'x-fastly-request-id',
  'x-azure-ref', 'x-vercel-id', 'x-nf-request-id', 'alt-svc', 'content-type', 'strict-transport-security',
  'content-security-policy', 'content-security-policy-report-only', 'x-frame-options', 'x-content-type-options',
  'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy',
  'cross-origin-embedder-policy', 'access-control-allow-origin', 'access-control-allow-credentials', 'x-xss-protection'
];

function pickHeaders(headers, { behindCloudflare = false } = {}) {
  const out = {};
  for (const name of INTERESTING_HEADERS) {
    if (WORKER_INJECTED_HEADERS.includes(name) && !behindCloudflare) continue;
    const value = headers.get(name);
    if (value !== null) out[name] = value.length > 500 ? `${value.substring(0, 500)}…` : value;
  }
  return out;
}

function getSetCookies(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const raw = headers.get('set-cookie');
  return raw ? raw.split(/,(?=\s*[^;,=\s]+=[^;,]*)/) : [];
}

/**
 * Known cookie names -> purpose category. Matched in order; first match wins.
 * Categories: Session, Security, Analytics, Marketing, Consent, Functional, Load balancing.
 */
const COOKIE_PURPOSES = [
  { pattern: /^(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|\.AspNetCore\.(Session|Cookies|Identity\.Application)|laravel_session|connect\.sid|sessionid|_session_id|session|sid|ci_session|CFID|CFTOKEN|_[a-z0-9_]+_session|wordpress_logged_in_.*|wordpress_sec_.*|wp-settings-.*)$/i, category: 'Session', vendor: null },
  { pattern: /^(XSRF-TOKEN|csrftoken|_csrf|csrf_token|__RequestVerificationToken.*|\.AspNetCore\.Antiforgery\..*)$/i, category: 'Security', vendor: 'CSRF protection' },
  { pattern: /^(__cf_bm|cf_clearance|__cfruid|_cfuvid|__cflb|cf_chl_.*)$/i, category: 'Security', vendor: 'Cloudflare' },
  { pattern: /^(incap_ses_.*|visid_incap_.*|nlbi_.*)$/i, category: 'Security', vendor: 'Imperva' },
  { pattern: /^(_px.*|_pxhd|_pxvid)$/i, category: 'Security', vendor: 'HUMAN / PerimeterX' },
  { pattern: /^(datadome)$/i, category: 'Security', vendor: 'DataDome' },
  { pattern: /^(AWSALB|AWSALBCORS|AWSELB|AWSALBTG|AWSALBTGCORS)$/i, category: 'Load balancing', vendor: 'AWS' },
  { pattern: /^(ARRAffinity|ARRAffinitySameSite)$/i, category: 'Load balancing', vendor: 'Azure App Service' },
  { pattern: /^(BIGipServer.*|TS[0-9a-f]{6,})$/i, category: 'Load balancing', vendor: 'F5' },
  { pattern: /^(OptanonConsent|OptanonAlertBoxClosed|CookieConsent|cookieyes-consent|euconsent-v2|__cmpcc.*|cookielawinfo-.*|didomi_token|_iub_cs-.*|CookieControl|cookie_consent.*)$/i, category: 'Consent', vendor: 'Consent manager' },
  { pattern: /^(_ga|_ga_.*|_gid|_gat.*|__utm[a-z]+|_dc_gtm_.*)$/i, category: 'Analytics', vendor: 'Google Analytics' },
  { pattern: /^(_hj.*)$/i, category: 'Analytics', vendor: 'Hotjar' },
  { pattern: /^(_clck|_clsk|CLID|SM|MR)$/i, category: 'Analytics', vendor: 'Microsoft Clarity' },
  { pattern: /^(_pk_.*|MATOMO_SESSID)$/i, category: 'Analytics', vendor: 'Matomo' },
  { pattern: /^(ajs_.*)$/i, category: 'Analytics', vendor: 'Segment' },
  { pattern: /^(amp_.*|AMP_.*)$/i, category: 'Analytics', vendor: 'Amplitude' },
  { pattern: /^(mp_.*_mixpanel)$/i, category: 'Analytics', vendor: 'Mixpanel' },
  { pattern: /^(s_cc|s_sq|s_vi|s_fid|AMCV_.*|AMCVS_.*)$/i, category: 'Analytics', vendor: 'Adobe Analytics' },
  { pattern: /^(_fbp|_fbc|fr|datr|sb)$/i, category: 'Marketing', vendor: 'Meta' },
  { pattern: /^(_gcl_.*|IDE|test_cookie|NID|DSID|__gads|__gpi|__eoi|1P_JAR|AEC)$/i, category: 'Marketing', vendor: 'Google Ads' },
  { pattern: /^(_uetsid|_uetvid|MUID|MSPTC|ANONCHK)$/i, category: 'Marketing', vendor: 'Microsoft Advertising' },
  { pattern: /^(_tt_.*|_ttp|ttwid|tt_.*)$/i, category: 'Marketing', vendor: 'TikTok' },
  { pattern: /^(li_.*|bcookie|bscookie|lidc|UserMatchHistory|AnalyticsSyncHistory|lang)$/i, category: 'Marketing', vendor: 'LinkedIn' },
  { pattern: /^(_pin_unauth|_pinterest_.*)$/i, category: 'Marketing', vendor: 'Pinterest' },
  { pattern: /^(_rdt_uuid)$/i, category: 'Marketing', vendor: 'Reddit' },
  { pattern: /^(personalization_id|guest_id.*|muc_ads)$/i, category: 'Marketing', vendor: 'X / Twitter' },
  { pattern: /^(YSC|VISITOR_INFO1_LIVE|VISITOR_PRIVACY_METADATA|__Secure-YEC|LOGIN_INFO)$/i, category: 'Marketing', vendor: 'YouTube' },
  { pattern: /^(__qca|_parsely_.*|__hstc|hubspotutk|__hssc|__hssrc|_hjAbsoluteSessionInProgress)$/i, category: 'Marketing', vendor: 'Marketing automation' },
  { pattern: /^(_cb|_cb_svref|_chartbeat\d*|_v__chartbeat\d*)$/i, category: 'Analytics', vendor: 'Chartbeat' },
  { pattern: /^(__pat|__pvi|__tbc|xbc|__pnahc|__tac|__tae|__pil)$/i, category: 'Analytics', vendor: 'Piano' },
  { pattern: /^(optimizely.*)$/i, category: 'Analytics', vendor: 'Optimizely' },
  { pattern: /^(cX_.*|gckp)$/i, category: 'Marketing', vendor: 'Cxense' },
  { pattern: /^(_bti|_bts|bounceClientVisit.*)$/i, category: 'Marketing', vendor: 'Wunderkind' },
  { pattern: /^(cto_.*)$/i, category: 'Marketing', vendor: 'Criteo' },
  { pattern: /^(pbjs_.*|_sharedid.*|sharedid)$/i, category: 'Marketing', vendor: 'Prebid' },
  { pattern: /^(__stripe_mid|__stripe_sid)$/i, category: 'Security', vendor: 'Stripe (fraud prevention)' },
  { pattern: /^(_OT_.*|OTAdditionalConsentString)$/i, category: 'Consent', vendor: 'OneTrust' },
  { pattern: /^(sp|_sp_id\..*|_sp_ses\..*)$/i, category: 'Analytics', vendor: 'Snowplow' },
  { pattern: /^(nol_fpid|IMRID)$/i, category: 'Analytics', vendor: 'Nielsen' },
  { pattern: /^(_lr_.*|_pubcid|panoramaId.*|_cc_.*|__gpi)$/i, category: 'Marketing', vendor: 'Ad tech' },
  { pattern: /^(locale|language|lang|i18n.*|currency|theme|timezone|tz|country|region|preferred_color_mode)$/i, category: 'Functional', vendor: null }
];

/** Third-party cookie domains -> vendor/category (used when the cookie name is not recognised). */
const COOKIE_DOMAIN_VENDORS = [
  [/(^|\.)(doubleclick\.net|googlesyndication\.com|googleadservices\.com)$/, 'Marketing', 'Google Ads'],
  [/(^|\.)(google-analytics\.com|analytics\.google\.com)$/, 'Analytics', 'Google Analytics'],
  [/(^|\.)(facebook\.com|facebook\.net)$/, 'Marketing', 'Meta'],
  [/(^|\.)(bing\.com|clarity\.ms)$/, 'Marketing', 'Microsoft'],
  [/(^|\.)(linkedin\.com|licdn\.com)$/, 'Marketing', 'LinkedIn'],
  [/(^|\.)(tiktok\.com|tiktokw\.us)$/, 'Marketing', 'TikTok'],
  [/(^|\.)(twitter\.com|x\.com|ads-twitter\.com)$/, 'Marketing', 'X / Twitter'],
  [/(^|\.)(youtube\.com)$/, 'Marketing', 'YouTube'],
  [/(^|\.)(adnxs\.com)$/, 'Marketing', 'Xandr'],
  [/(^|\.)(rubiconproject\.com)$/, 'Marketing', 'Magnite'],
  [/(^|\.)(pubmatic\.com)$/, 'Marketing', 'PubMatic'],
  [/(^|\.)(openx\.net)$/, 'Marketing', 'OpenX'],
  [/(^|\.)(casalemedia\.com)$/, 'Marketing', 'Index Exchange'],
  [/(^|\.)(adsrvr\.org)$/, 'Marketing', 'The Trade Desk'],
  [/(^|\.)(criteo\.com|criteo\.net)$/, 'Marketing', 'Criteo'],
  [/(^|\.)(demdex\.net|everesttech\.net|omtrdc\.net)$/, 'Marketing', 'Adobe'],
  [/(^|\.)(smartadserver\.com)$/, 'Marketing', 'Equativ'],
  [/(^|\.)(3lift\.com)$/, 'Marketing', 'TripleLift'],
  [/(^|\.)(gumgum\.com)$/, 'Marketing', 'GumGum'],
  [/(^|\.)(taboola\.com)$/, 'Marketing', 'Taboola'],
  [/(^|\.)(outbrain\.com)$/, 'Marketing', 'Outbrain'],
  [/(^|\.)(amazon-adsystem\.com)$/, 'Marketing', 'Amazon Ads'],
  [/(^|\.)(id5-sync\.com)$/, 'Marketing', 'ID5'],
  [/(^|\.)(pippio\.com|rlcdn\.com)$/, 'Marketing', 'LiveRamp'],
  [/(^|\.)(rezync\.com|zeotap\.com)$/, 'Marketing', 'Identity resolution'],
  [/(^|\.)(mathtag\.com|ml314\.com|ladsp\.com|bidswitch\.net|agkn\.com|crwdcntrl\.net|bluekai\.com|tapad\.com|adform\.net|teads\.tv|yieldmo\.com|sharethrough\.com|sonobi\.com|media\.net|quantserve\.com|prmutv\.co|temu\.com|cxense\.com)$/, 'Marketing', 'Ad tech'],
  [/(^|\.)(scorecardresearch\.com)$/, 'Analytics', 'Comscore'],
  [/(^|\.)(imrworldwide\.com)$/, 'Analytics', 'Nielsen'],
  [/(^|\.)(dotmetrics\.net)$/, 'Analytics', 'Dotmetrics'],
  [/(^|\.)(chartbeat\.(com|net))$/, 'Analytics', 'Chartbeat'],
  [/(^|\.)(optimizely\.com)$/, 'Analytics', 'Optimizely'],
  [/(^|\.)(tinypass\.com|piano\.io)$/, 'Analytics', 'Piano'],
  [/(^|\.)(hotjar\.com)$/, 'Analytics', 'Hotjar'],
  [/(^|\.)(moatads\.com)$/, 'Analytics', 'Moat']
];

const SENSITIVE_COOKIE_CATEGORIES = new Set(['Session', 'Security', 'Load balancing']);

const TRACKING_CATEGORIES = new Set(['Analytics', 'Marketing']);
const SESSION_NAME_HINT = /(sess|sid$|auth|token|login|jwt)/i;
const MAX_COOKIES = 150;
const BROWSER_COOKIE_LIFETIME_CAP_DAYS = 400; // Chrome caps cookie lifetime at 400 days

function classifyCookie(name, domain) {
  const match = COOKIE_PURPOSES.find((c) => c.pattern.test(name));
  if (match) return { category: match.category, vendor: match.vendor };
  const byDomain = COOKIE_DOMAIN_VENDORS.find(([re]) => re.test(domain || ''));
  if (byDomain) return { category: byDomain[1], vendor: byDomain[2] };
  if (SESSION_NAME_HINT.test(name) && name.length <= 40) return { category: 'Session', vendor: null };
  return { category: 'Unclassified', vendor: null };
}

/**
 * Parse a Set-Cookie header value into attributes (value is not retained, only its length).
 */
function parseSetCookie(header, requestUrl) {
  const [nameValue, ...attrs] = header.split(';').map((s) => s.trim());
  const eq = nameValue.indexOf('=');
  const name = (eq >= 0 ? nameValue.substring(0, eq) : nameValue).trim();
  const value = eq >= 0 ? nameValue.substring(eq + 1) : '';
  const attr = {};
  for (const a of attrs) {
    const i = a.indexOf('=');
    const key = (i >= 0 ? a.substring(0, i) : a).trim().toLowerCase();
    attr[key] = i >= 0 ? a.substring(i + 1).trim() : true;
  }

  let expires = null;
  if (attr['max-age'] !== undefined && /^-?\d+$/.test(String(attr['max-age']))) {
    expires = new Date(Date.now() + Number.parseInt(attr['max-age'], 10) * 1000).toISOString();
  } else if (typeof attr.expires === 'string' && !Number.isNaN(Date.parse(attr.expires))) {
    expires = new Date(attr.expires).toISOString();
  }

  const host = safeHost(requestUrl) || '';
  return {
    name,
    domain: (typeof attr.domain === 'string' ? attr.domain : host).replace(/^\./, '').toLowerCase(),
    hostOnly: typeof attr.domain !== 'string',
    path: typeof attr.path === 'string' ? attr.path : '/',
    secure: attr.secure === true,
    httpOnly: attr.httponly === true,
    sameSite: typeof attr.samesite === 'string' ? attr.samesite.toLowerCase() : null,
    partitioned: attr.partitioned === true,
    expires,
    valueLength: value.length,
    setBy: requestUrl
  };
}

/**
 * Builds the cookie inventory from Set-Cookie headers on every hop of the redirect chain
 * plus cookies observed by the browser while rendering (includes cookies set by JavaScript
 * and by third-party resources). Cookie values are never returned.
 */
function analyzeCookies({ headerCookies, browserCookies, targetDomain, isHttps }) {
  const byKey = new Map();
  const keyOf = (c) => `${c.name}|${c.domain}|${c.path}`;

  for (const c of headerCookies) {
    byKey.set(keyOf(c), { ...c, sources: ['http-header'] });
  }

  for (const b of browserCookies || []) {
    const cookie = {
      name: b.name,
      domain: (b.domain || '').replace(/^\./, '').toLowerCase(),
      hostOnly: !String(b.domain || '').startsWith('.'),
      path: b.path || '/',
      secure: !!b.secure,
      httpOnly: !!b.httpOnly,
      sameSite: b.sameSite ? String(b.sameSite).toLowerCase() : null,
      partitioned: !!b.partitionKey,
      expires: b.session || !(b.expires > 0) ? null : new Date(b.expires * 1000).toISOString(),
      valueLength: typeof b.value === 'string' ? b.value.length : null,
      setBy: null
    };
    const existing = byKey.get(keyOf(cookie));
    if (existing) {
      if (!existing.sources.includes('browser')) existing.sources.push('browser');
    } else {
      byKey.set(keyOf(cookie), { ...cookie, sources: ['browser'] });
    }
  }

  const now = Date.now();
  const allItems = [...byKey.values()].map((c) => {
    const { category, vendor } = classifyCookie(c.name, c.domain);
    const thirdParty = !!targetDomain && getRegistrableDomain(c.domain) !== targetDomain;
    const lifetimeDays = c.expires ? Math.round((new Date(c.expires).getTime() - now) / 86_400_000) : null;
    const sensitive = SENSITIVE_COOKIE_CATEGORIES.has(category);
    const issues = [];
    // Strict attribute checks apply to cookies that carry session / security state;
    // analytics and marketing cookies are reported but not flagged for missing HttpOnly/SameSite.
    if (isHttps && !c.secure && (sensitive || category === 'Unclassified')) issues.push('missing Secure');
    // Cookies from known vendor scripts (Stripe, Cloudflare, AWS...) are set by the vendor and outside the site's control
    const vendorManaged = !!vendor && vendor !== 'CSRF protection';
    if (!c.httpOnly && sensitive && !vendorManaged && !/^(XSRF-TOKEN|csrftoken|_csrf)$/i.test(c.name)) issues.push('missing HttpOnly');
    if (!c.sameSite && sensitive) issues.push('missing SameSite');
    if (c.sameSite === 'none' && !c.secure) issues.push('SameSite=None without Secure');
    if (/^__Host-/.test(c.name) && (!c.secure || !c.hostOnly || c.path !== '/')) issues.push('invalid __Host- prefix usage');
    if (/^__Secure-/.test(c.name) && !c.secure) issues.push('invalid __Secure- prefix usage');
    if (lifetimeDays !== null && lifetimeDays > BROWSER_COOKIE_LIFETIME_CAP_DAYS) issues.push(`lifetime over ${BROWSER_COOKIE_LIFETIME_CAP_DAYS} days`);
    return {
      name: c.name,
      domain: c.domain,
      path: c.path,
      category,
      vendor,
      thirdParty,
      session: !c.expires,
      expires: c.expires,
      lifetimeDays,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite,
      partitioned: c.partitioned,
      valueLength: c.valueLength,
      sources: c.sources,
      setBy: c.setBy,
      issues
    };
  });

  const order = ['Session', 'Security', 'Load balancing', 'Consent', 'Functional', 'Analytics', 'Marketing', 'Unclassified'];
  allItems.sort((a, b) => (Number(a.thirdParty) - Number(b.thirdParty))
    || (b.issues.length > 0) - (a.issues.length > 0)
    || order.indexOf(a.category) - order.indexOf(b.category)
    || a.name.localeCompare(b.name));

  // Summary counts cover every cookie; the itemised list is capped to keep the response small
  const items = allItems;
  const byCategory = {};
  for (const c of items) byCategory[c.category] = (byCategory[c.category] || 0) + 1;

  return {
    total: items.length,
    firstParty: items.filter((c) => !c.thirdParty).length,
    thirdParty: items.filter((c) => c.thirdParty).length,
    session: items.filter((c) => c.session).length,
    persistent: items.filter((c) => !c.session).length,
    tracking: items.filter((c) => TRACKING_CATEGORIES.has(c.category)).length,
    withIssues: items.filter((c) => c.issues.length).length,
    byCategory,
    thirdPartyDomains: [...new Set(items.filter((c) => c.thirdParty).map((c) => getRegistrableDomain(c.domain) || c.domain))],
    browserInspected: Array.isArray(browserCookies),
    truncated: items.length > MAX_COOKIES,
    items: items.slice(0, MAX_COOKIES)
  };
}

function analyzeSecurityHeaders(headers, isHttps) {
  const results = [];
  const add = (name, status, value, note) => results.push({ name, status, value: value ?? null, note });

  const hsts = headers.get('strict-transport-security');
  if (!isHttps) {
    add('Strict-Transport-Security', 'n/a', hsts, 'Not applicable to plain HTTP responses');
  } else if (!hsts) {
    add('Strict-Transport-Security', 'missing', null, 'HSTS not set; browsers may be downgraded to HTTP on first visit');
  } else {
    const maxAge = Number.parseInt(/max-age=(\d+)/i.exec(hsts)?.[1] || '0', 10);
    const weak = maxAge < 15_552_000; // 180 days
    add('Strict-Transport-Security', weak ? 'weak' : 'good', hsts,
      weak ? 'max-age below 180 days' : `${/includesubdomains/i.test(hsts) ? 'includeSubDomains' : 'host only'}${/preload/i.test(hsts) ? ', preload' : ''}`);
  }

  const csp = headers.get('content-security-policy');
  if (!csp) {
    add('Content-Security-Policy', headers.get('content-security-policy-report-only') ? 'weak' : 'missing',
      headers.get('content-security-policy-report-only'), headers.get('content-security-policy-report-only') ? 'Report-only mode, not enforced' : 'No CSP; XSS impact is not mitigated');
  } else {
    const unsafe = /'unsafe-inline'|'unsafe-eval'/.test(csp) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(csp);
    add('Content-Security-Policy', unsafe ? 'weak' : 'good', csp, unsafe ? "Allows 'unsafe-inline' / 'unsafe-eval'" : 'Present');
  }

  const xfo = headers.get('x-frame-options');
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  add('X-Frame-Options', xfo || frameAncestors ? 'good' : 'missing', xfo,
    xfo ? 'Present' : frameAncestors ? 'Covered by CSP frame-ancestors' : 'Page can be framed (clickjacking)');

  const xcto = headers.get('x-content-type-options');
  add('X-Content-Type-Options', xcto && /nosniff/i.test(xcto) ? 'good' : 'missing', xcto, xcto ? 'Present' : 'MIME sniffing not disabled');

  const rp = headers.get('referrer-policy');
  add('Referrer-Policy', rp ? (/unsafe-url/i.test(rp) ? 'weak' : 'good') : 'missing', rp, rp ? 'Present' : 'Browser default referrer policy');

  const pp = headers.get('permissions-policy');
  add('Permissions-Policy', pp ? 'good' : 'missing', pp, pp ? 'Present' : 'Browser features not restricted');

  const coop = headers.get('cross-origin-opener-policy');
  add('Cross-Origin-Opener-Policy', coop ? 'good' : 'missing', coop, coop ? 'Present' : 'Not set');

  const acao = headers.get('access-control-allow-origin');
  if (acao) {
    const credentials = (headers.get('access-control-allow-credentials') || '').toLowerCase() === 'true';
    add('Access-Control-Allow-Origin', acao === '*' && credentials ? 'weak' : 'info', acao,
      acao === '*' ? (credentials ? 'Wildcard CORS combined with credentials' : 'Wildcard CORS') : 'CORS enabled for specific origin');
  }

  return results;
}

// ---------------------------------------------------------------------------
// Technology fingerprinting
// ---------------------------------------------------------------------------

/**
 * Static table of known-vulnerable or end-of-life versions.
 * This is intentionally small and conservative; it is not a substitute for a full SCA / CVE database.
 */
const KNOWN_VULNERABILITIES = [
  { name: 'jQuery', below: '1.9.0', severity: 'high', advisories: ['CVE-2012-6708', 'CVE-2015-9251'], note: 'XSS via selector / cross-domain AJAX handling' },
  { name: 'jQuery', below: '3.5.0', severity: 'medium', advisories: ['CVE-2019-11358', 'CVE-2020-11022', 'CVE-2020-11023'], note: 'Prototype pollution and XSS in htmlPrefilter' },
  { name: 'jQuery UI', below: '1.13.0', severity: 'medium', advisories: ['CVE-2021-41182', 'CVE-2021-41183', 'CVE-2021-41184'], note: 'XSS in several widget options' },
  { name: 'Bootstrap', below: '3.4.1', severity: 'medium', advisories: ['CVE-2018-14040', 'CVE-2018-14041', 'CVE-2019-8331'], note: 'XSS in tooltip / data-* attributes' },
  { name: 'Bootstrap', from: '4.0.0', below: '4.3.1', severity: 'medium', advisories: ['CVE-2019-8331'], note: 'XSS in tooltip / popover data-template' },
  { name: 'AngularJS', below: '2.0.0', severity: 'medium', advisories: [], note: 'AngularJS 1.x is end-of-life (Dec 2021) and receives no security fixes' },
  { name: 'Lodash', below: '4.17.21', severity: 'high', advisories: ['CVE-2020-8203', 'CVE-2021-23337'], note: 'Prototype pollution / command injection in template' },
  { name: 'Moment.js', below: '2.29.4', severity: 'medium', advisories: ['CVE-2022-24785', 'CVE-2022-31129'], note: 'Path traversal / ReDoS' },
  { name: 'Handlebars', below: '4.7.7', severity: 'high', advisories: ['CVE-2021-23369', 'CVE-2021-23383'], note: 'Remote code execution via templates' },
  { name: 'Underscore', below: '1.13.0', severity: 'medium', advisories: ['CVE-2021-23358'], note: 'Arbitrary code execution in template' },
  { name: 'Vue', below: '3.0.0', severity: 'low', advisories: [], note: 'Vue 2 reached end-of-life on Dec 31, 2023' },
  { name: 'PHP', below: '8.2.0', severity: 'high', advisories: [], note: 'PHP below 8.2 is end-of-life and no longer receives security fixes' },
  { name: 'Apache HTTP Server', below: '2.4.0', severity: 'high', advisories: [], note: 'Apache 2.2 and older are end-of-life' },
  { name: 'Apache HTTP Server', exact: ['2.4.49', '2.4.50'], severity: 'critical', advisories: ['CVE-2021-41773', 'CVE-2021-42013'], note: 'Path traversal / remote code execution' },
  { name: 'nginx', below: '1.20.1', severity: 'medium', advisories: ['CVE-2021-23017'], note: 'DNS resolver off-by-one heap write' },
  { name: 'Microsoft IIS', below: '10.0', severity: 'high', advisories: [], note: 'IIS versions below 10 ship with end-of-life Windows Server releases' },
  { name: 'OpenSSL', below: '3.0.0', severity: 'high', advisories: [], note: 'OpenSSL 1.1.1 and older are end-of-life' }
];

function matchVulnerabilities(name, version) {
  if (!version || !/^\d/.test(version)) return [];
  return KNOWN_VULNERABILITIES.filter((v) => {
    if (v.name !== name) return false;
    if (v.exact) return v.exact.includes(version);
    if (v.from && compareVersions(version, v.from) < 0) return false;
    return compareVersions(version, v.below) < 0;
  }).map(({ severity, advisories, note }) => ({ severity, advisories, note }));
}

const SCRIPT_LIBRARIES = [
  { name: 'jQuery UI', category: 'JavaScript library', tokens: ['jquery-ui', 'jqueryui', 'jquery.ui'] },
  { name: 'jQuery Migrate', category: 'JavaScript library', tokens: ['jquery-migrate', 'jquery.migrate'] },
  { name: 'jQuery', category: 'JavaScript library', tokens: ['jquery'] },
  { name: 'Bootstrap', category: 'UI framework', tokens: ['bootstrap'], generic: true },
  { name: 'AngularJS', category: 'JavaScript framework', tokens: ['angular.js', 'angular.min.js', 'angularjs'] },
  { name: 'React', category: 'JavaScript framework', tokens: ['react-dom', 'react'], generic: true },
  { name: 'Vue', category: 'JavaScript framework', tokens: ['vue'], generic: true },
  { name: 'Lodash', category: 'JavaScript library', tokens: ['lodash'] },
  { name: 'Underscore', category: 'JavaScript library', tokens: ['underscore'], generic: true },
  { name: 'Moment.js', category: 'JavaScript library', tokens: ['moment'], generic: true },
  { name: 'Handlebars', category: 'JavaScript library', tokens: ['handlebars'] },
  { name: 'D3', category: 'JavaScript library', tokens: ['d3'], generic: true },
  { name: 'Popper', category: 'JavaScript library', tokens: ['popper'], generic: true },
  { name: 'Font Awesome', category: 'Font library', tokens: ['font-awesome', 'fontawesome'] },
  { name: 'Swiper', category: 'JavaScript library', tokens: ['swiper'], generic: true },
  { name: 'GSAP', category: 'JavaScript library', tokens: ['gsap'] },
  { name: 'Axios', category: 'JavaScript library', tokens: ['axios'], generic: true },
  { name: 'DOMPurify', category: 'JavaScript library', tokens: ['dompurify', 'purify'], generic: true },
  { name: 'Chart.js', category: 'JavaScript library', tokens: ['chart.js', 'chart.umd', 'chart.min'] },
  { name: 'Alpine.js', category: 'JavaScript framework', tokens: ['alpinejs', 'alpine'], generic: true },
  { name: 'htmx', category: 'JavaScript library', tokens: ['htmx'] }
];

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Identify a library + version from a script/style URL.
 */
function identifyAssetUrl(assetUrl) {
  const lower = assetUrl.toLowerCase();
  const file = lower.split(/[?#]/)[0];
  for (const lib of SCRIPT_LIBRARIES) {
    for (const token of lib.tokens) {
      const t = escapeRegex(token);
      // token must be a whole path segment component (avoid "react" in "reactive", "jquery" in "jquery-ui")
      const boundary = `(?:^|[/@._-])${t}(?=$|[/@._-])`;
      if (!new RegExp(boundary).test(file)) continue;
      if (lib.name === 'jQuery' && /jquery[-._]?(ui|migrate|validate|mobile|cookie|easing|lazy)/.test(file)) continue;

      const versionPatterns = [
        new RegExp(`${t}[@/-]v?(\\d+\\.\\d+(?:\\.\\d+)?)`),           // jquery-3.6.0.js, jquery@3.6.0, jquery/3.6.0/
        new RegExp(`${t}\\.(\\d+\\.\\d+\\.\\d+)`),                     // jquery.3.6.0.min.js
        new RegExp(`/(\\d+\\.\\d+\\.\\d+)/(?:[^/]*/)*[^/]*${t}`),      // /3.6.0/jquery.min.js (cdnjs)
        new RegExp(`${t}[^?]*\\?(?:.*&)?v(?:er)?=(\\d+\\.\\d+(?:\\.\\d+)?)`) // jquery.min.js?ver=3.6.0 (WordPress)
      ];
      let version = null;
      for (const pattern of versionPatterns) {
        const m = pattern.exec(lower);
        if (m) {
          version = m[1];
          break;
        }
      }
      // Common words (e.g. a site's own "bootstrap.js" loader) only count with a version or from a public CDN
      if (lib.generic && !version && !PUBLIC_CDN_HOSTS.test(lower)) return null;
      return { name: lib.name, category: lib.category, version };
    }
  }
  return null;
}

const PUBLIC_CDN_HOSTS = /\/\/(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|code\.jquery\.com|stackpath\.bootstrapcdn\.com|maxcdn\.bootstrapcdn\.com|ajax\.aspnetcdn\.com|cdn\.skypack\.dev|esm\.sh)\//;

const HTML_FINGERPRINTS = [
  { name: 'WordPress', category: 'CMS', pattern: /\/wp-(content|includes)\// },
  { name: 'Drupal', category: 'CMS', pattern: /Drupal\.settings|\/sites\/default\/files\/|drupal\.js|data-drupal-/ },
  { name: 'Joomla', category: 'CMS', pattern: /\/media\/(jui|system)\/js\/|Joomla!/ },
  { name: 'Magento', category: 'E-commerce', pattern: /Mage\.Cookies|\/static\/version\d+\/|data-mage-init/ },
  { name: 'Shopify', category: 'E-commerce', pattern: /cdn\.shopify\.com|Shopify\.theme/ },
  { name: 'WooCommerce', category: 'E-commerce', pattern: /woocommerce/ },
  { name: 'Squarespace', category: 'Website builder', pattern: /static1?\.squarespace\.com|Squarespace\./ },
  { name: 'Wix', category: 'Website builder', pattern: /static\.wixstatic\.com|wix-bolt|_wixCssImports/ },
  { name: 'Webflow', category: 'Website builder', pattern: /data-wf-site|webflow\.js|assets\.website-files\.com/ },
  { name: 'Ghost', category: 'CMS', pattern: /ghost-(?:portal|sdk)|content="Ghost/ },
  { name: 'TYPO3', category: 'CMS', pattern: /\/typo3conf\/|\/typo3temp\/|\/typo3\/sysext\// },
  { name: 'Umbraco', category: 'CMS', pattern: /\/umbraco\/|umbraco-forms/i },
  { name: 'Craft CMS', category: 'CMS', pattern: /\/cpresources\/|craftcms/i },
  { name: 'Concrete CMS', category: 'CMS', pattern: /\/concrete\/(js|css|images)\/|CCM_DISPATCHER_FILENAME/ },
  { name: 'PrestaShop', category: 'E-commerce', pattern: /prestashop|\/modules\/ps_[a-z]+\// },
  { name: 'OpenCart', category: 'E-commerce', pattern: /catalog\/view\/(theme|javascript)\// },
  { name: 'Adobe Experience Manager', category: 'CMS', pattern: /\/etc\.clientlibs\/|\/content\/dam\/|\/libs\/granite\// },
  { name: 'Sitecore', category: 'CMS', pattern: /\/-\/media\/|\/sitecore\/shell\// },
  { name: 'BigCommerce', category: 'E-commerce', pattern: /cdn\d*\.bigcommerce\.com/ },
  { name: 'HubSpot CMS', category: 'CMS', pattern: /\/_hcms\/|\.hs-sites\.com|hubspotusercontent-[a-z0-9]+\.net\/hubfs\/[^\s\"']+\.(?:css|js)/ },
  { name: 'Next.js', category: 'JavaScript framework', pattern: /\/_next\/static\/|__NEXT_DATA__/ },
  { name: 'Nuxt', category: 'JavaScript framework', pattern: /\/_nuxt\/|window\.__NUXT__/ },
  { name: 'Gatsby', category: 'Static site generator', pattern: /id="___gatsby"|\/page-data\/app-data\.json/ },
  { name: 'SvelteKit', category: 'JavaScript framework', pattern: /\/_app\/immutable\/|__sveltekit_/ },
  { name: 'Astro', category: 'JavaScript framework', pattern: /\/_astro\/|astro-island/ },
  { name: 'Remix', category: 'JavaScript framework', pattern: /__remixContext|__remixManifest/ },
  { name: 'Angular', category: 'JavaScript framework', pattern: /ng-version="/ },
  { name: 'React', category: 'JavaScript framework', pattern: /data-reactroot|react-dom/ },
  { name: 'Vue', category: 'JavaScript framework', pattern: /data-v-[0-9a-f]{8}|data-v-app/ },
  { name: 'Blazor', category: 'Web framework', pattern: /_framework\/blazor\.(webassembly|server|web)\.js/ },
  { name: 'ASP.NET Web Forms', category: 'Web framework', pattern: /__VIEWSTATE|WebResource\.axd/ },
  { name: 'Laravel', category: 'Web framework', pattern: /laravel_session|csrf-token" content=/ },
  { name: 'Google Tag Manager', category: 'Analytics', pattern: /googletagmanager\.com\/gtm\.js/ },
  { name: 'Google Analytics', category: 'Analytics', pattern: /google-analytics\.com\/(analytics|ga)\.js|googletagmanager\.com\/gtag\/js/ },
  { name: 'Cloudflare Web Analytics', category: 'Analytics', pattern: /static\.cloudflareinsights\.com\/beacon/ },
  { name: 'Hotjar', category: 'Analytics', pattern: /static\.hotjar\.com/ },
  { name: 'Google reCAPTCHA', category: 'Security', pattern: /google\.com\/recaptcha|gstatic\.com\/recaptcha/ },
  { name: 'hCaptcha', category: 'Security', pattern: /hcaptcha\.com\/1\/api\.js/ },
  { name: 'Cloudflare Turnstile', category: 'Security', pattern: /challenges\.cloudflare\.com\/turnstile/ }
];

const COOKIE_FINGERPRINTS = [
  { pattern: /^PHPSESSID$/i, name: 'PHP', category: 'Programming language' },
  { pattern: /^JSESSIONID$/i, name: 'Java Servlet', category: 'Web framework' },
  { pattern: /^(ASP\.NET_SessionId|\.AspNetCore\.)/i, name: 'ASP.NET', category: 'Web framework' },
  { pattern: /^laravel_session$/i, name: 'Laravel', category: 'Web framework' },
  { pattern: /^(csrftoken|django_language)$/i, name: 'Django', category: 'Web framework' },
  { pattern: /^_[a-z0-9_]+_session$/i, name: 'Ruby on Rails', category: 'Web framework' },
  { pattern: /^connect\.sid$/i, name: 'Express', category: 'Web framework' },
  { pattern: /^(wordpress_|wp-settings)/i, name: 'WordPress', category: 'CMS' },
  { pattern: /^(__cf_bm|__cfruid|cf_clearance)$/i, name: 'Cloudflare', category: 'CDN / Security' },
  { pattern: /^AWSALB(CORS)?$/i, name: 'AWS Elastic Load Balancing', category: 'Load balancer' },
  { pattern: /^ARRAffinity(SameSite)?$/i, name: 'Azure App Service', category: 'PaaS' },
  { pattern: /^(incap_ses|visid_incap)/i, name: 'Imperva Incapsula', category: 'CDN / Security' },
  { pattern: /^_shopify/i, name: 'Shopify', category: 'E-commerce' },
  { pattern: /^UMB_/i, name: 'Umbraco', category: 'CMS' },
  { pattern: /^CraftSessionId$/i, name: 'Craft CMS', category: 'CMS' },
  { pattern: /^PrestaShop-/i, name: 'PrestaShop', category: 'E-commerce' },
  { pattern: /^OCSESSID$/i, name: 'OpenCart', category: 'E-commerce' },
  { pattern: /^SC_ANALYTICS_GLOBAL_COOKIE$/i, name: 'Sitecore', category: 'CMS' },
  { pattern: /^exp_(tracker|last_visit|last_activity|csrf_token)$/i, name: 'ExpressionEngine', category: 'CMS' },
  { pattern: /^(GUEST_LANGUAGE_ID|COOKIE_SUPPORT|LFR_SESSION_STATE_\d+)$/i, name: 'Liferay', category: 'CMS' },
  { pattern: /^(sw-states|sw-context-token|sw-cache-hash)$/i, name: 'Shopware', category: 'E-commerce' },
  { pattern: /^(EPi:StateMarker|EPiServer\.|\.EPiForm)/i, name: 'Optimizely CMS', category: 'CMS' },
  { pattern: /^grav-site-/i, name: 'Grav', category: 'CMS' },
  { pattern: /^kirby_session$/i, name: 'Kirby', category: 'CMS' },
  { pattern: /^statamic_session$/i, name: 'Statamic', category: 'CMS' }
];

function parseServerSoftware(value) {
  const results = [];
  if (!value) return results;
  const productMap = [
    [/^apache$/i, 'Apache HTTP Server', 'Web server'],
    [/^nginx$/i, 'nginx', 'Web server'],
    [/^openresty$/i, 'OpenResty', 'Web server'],
    [/^microsoft-iis$/i, 'Microsoft IIS', 'Web server'],
    [/^litespeed$/i, 'LiteSpeed', 'Web server'],
    [/^openssl$/i, 'OpenSSL', 'TLS library'],
    [/^php$/i, 'PHP', 'Programming language'],
    [/^gunicorn$/i, 'Gunicorn', 'Web server'],
    [/^caddy$/i, 'Caddy', 'Web server'],
    [/^kestrel$/i, 'Kestrel', 'Web server'],
    [/^envoy$/i, 'Envoy', 'Proxy'],
    [/^cloudflare$/i, 'Cloudflare', 'CDN / Security'],
    [/^amazons3$/i, 'Amazon S3', 'Storage'],
    [/^github\.com$/i, 'GitHub Pages', 'Hosting'],
    [/^vercel$/i, 'Vercel', 'Hosting'],
    [/^netlify$/i, 'Netlify', 'Hosting'],
    [/^gws$/i, 'Google Web Server', 'Web server'],
    [/^tengine$/i, 'Tengine', 'Web server'],
    [/^jetty$/i, 'Jetty', 'Web server'],
    [/^tomcat|apache-coyote$/i, 'Apache Tomcat', 'Web server'],
    [/^express$/i, 'Express', 'Web framework'],
    [/^asp\.net$/i, 'ASP.NET', 'Web framework'],
    [/^next\.js$/i, 'Next.js', 'JavaScript framework'],
    [/^nuxt$/i, 'Nuxt', 'JavaScript framework'],
    [/^wordpress$/i, 'WordPress', 'CMS'],
    [/^drupal$/i, 'Drupal', 'CMS'],
    [/^varnish$/i, 'Varnish', 'Cache']
  ];
  const tokenRegex = /([A-Za-z][A-Za-z0-9._-]*)(?:\/([0-9][0-9A-Za-z._-]*))?/g;
  let m;
  while ((m = tokenRegex.exec(value)) !== null) {
    const [, product, version] = m;
    const entry = productMap.find(([re]) => re.test(product));
    if (entry) results.push({ name: entry[1], category: entry[2], version: version ? (/^\d+(?:\.\d+)*[a-z]?/i.exec(version)?.[0] || version) : null, rawVersion: version || null });
  }
  return results;
}

function fingerprintTechnologies({ headers, html, cookies, runtimeLibraries, renderedRequests, bannerLibraries }) {
  const techs = new Map();
  const add = (name, category, version, source, evidence) => {
    const existing = techs.get(name);
    if (existing) {
      if (!existing.version && version) existing.version = version;
      if (!existing.sources.includes(source)) existing.sources.push(source);
      if (evidence && existing.evidence.length < 3 && !existing.evidence.includes(evidence)) existing.evidence.push(evidence);
      return;
    }
    techs.set(name, { name, category, version: version || null, sources: [source], evidence: evidence ? [evidence] : [] });
  };

  // Headers
  for (const t of parseServerSoftware(headers.get('server'))) add(t.name, t.category, t.version, 'header', `Server: ${headers.get('server')}`);
  for (const t of parseServerSoftware(headers.get('x-powered-by'))) add(t.name, t.category, t.version, 'header', `X-Powered-By: ${headers.get('x-powered-by')}`);
  if (headers.get('x-aspnet-version')) add('ASP.NET', 'Web framework', headers.get('x-aspnet-version'), 'header', `X-AspNet-Version: ${headers.get('x-aspnet-version')}`);
  if (headers.get('x-aspnetmvc-version')) add('ASP.NET MVC', 'Web framework', headers.get('x-aspnetmvc-version'), 'header', `X-AspNetMvc-Version: ${headers.get('x-aspnetmvc-version')}`);
  if (headers.get('x-drupal-cache') || headers.get('x-drupal-dynamic-cache')) add('Drupal', 'CMS', null, 'header', 'X-Drupal-Cache');
  if (headers.get('x-shopify-stage') || headers.get('x-shopid')) add('Shopify', 'E-commerce', null, 'header', 'X-Shopify-Stage');
  if (headers.get('x-wix-request-id')) add('Wix', 'Website builder', null, 'header', 'X-Wix-Request-Id');
  if (headers.get('x-pingback') || /wp-json/.test(headers.get('link') || '')) add('WordPress', 'CMS', null, 'header', 'X-Pingback / wp-json link');
  if (headers.get('x-litespeed-cache')) add('LiteSpeed Cache', 'Cache', null, 'header', 'X-LiteSpeed-Cache');
  if (headers.get('x-varnish')) add('Varnish', 'Cache', null, 'header', 'X-Varnish');
  if (headers.get('x-nextjs-cache') || headers.get('x-nextjs-prerender')) add('Next.js', 'JavaScript framework', null, 'header', 'X-Nextjs-Cache');
  const generatorHeader = headers.get('x-generator');
  if (generatorHeader) add(generatorHeader.split(/\s+/)[0], 'CMS', /(?<!\d)\d+(\.\d+)+/.exec(generatorHeader)?.[0], 'header', `X-Generator: ${generatorHeader}`);

  // Cookies
  for (const cookie of cookies) {
    const fp = COOKIE_FINGERPRINTS.find((f) => f.pattern.test(cookie.name));
    if (fp) add(fp.name, fp.category, null, 'cookie', `Cookie: ${cookie.name}`);
  }

  // HTML
  if (html) {
    const generators = [...html.matchAll(/<meta[^>]+name=["']generator["'][^>]*content=["']([^"']+)["']/gi), ...html.matchAll(/<meta[^>]+content=["']([^"']+)["'][^>]*name=["']generator["']/gi)];
    for (const g of generators) {
      const content = g[1].substring(0, 300); // site-controlled; real generator values are short
      const version = /\b(\d+(?:\.\d+)*)\b/.exec(content)?.[1] || null;
      const versionStart = content.search(/(?<!\d)\d+\b/);
      const name = (versionStart === -1 ? content : content.substring(0, versionStart).replace(/v$/, '')).trim() || content;
      add(name, 'CMS / Generator', version, 'html', `meta generator: ${content}`);
    }

    for (const fp of HTML_FINGERPRINTS) {
      if (fp.pattern.test(html)) add(fp.name, fp.category, null, 'html', fp.pattern.source.substring(0, 60));
    }

    const ngVersion = /ng-version="([\d.]+)"/.exec(html)?.[1];
    if (ngVersion) add('Angular', 'JavaScript framework', ngVersion, 'html', `ng-version="${ngVersion}"`);

    for (const asset of extractAssetUrls(html)) {
      const lib = identifyAssetUrl(asset);
      if (lib) add(lib.name, lib.category, lib.version, 'html', asset.length > 120 ? `${asset.substring(0, 120)}…` : asset);
    }
  }

  // Rendered page (browser runtime)
  for (const [name, version] of Object.entries(runtimeLibraries || {})) {
    const lib = RUNTIME_LIBRARY_NAMES[name] || { name, category: 'JavaScript library' };
    add(lib.name, lib.category, typeof version === 'string' && /^\d/.test(version) ? version : null, 'runtime', `window global: ${name}`);
  }
  for (const req of renderedRequests || []) {
    if (req.type !== 'script' && req.type !== 'stylesheet') continue;
    const lib = identifyAssetUrl(req.url);
    if (lib) add(lib.name, lib.category, lib.version, 'network', req.url.length > 120 ? `${req.url.substring(0, 120)}…` : req.url);
  }

  for (const b of bannerLibraries || []) {
    const lib = SCRIPT_LIBRARIES.find((l) => l.name === b.name);
    add(b.name, lib?.category || 'JavaScript library', b.version, 'script-content', `banner in ${b.url.length > 100 ? `${b.url.substring(0, 100)}…` : b.url}`);
  }

  return [...techs.values()].map((t) => ({ ...t, vulnerabilities: matchVulnerabilities(t.name, t.version) }))
    .sort((a, b) => (b.vulnerabilities.length - a.vulnerabilities.length) || a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
}

const RUNTIME_LIBRARY_NAMES = {
  jQuery: { name: 'jQuery', category: 'JavaScript library' },
  jQueryUI: { name: 'jQuery UI', category: 'JavaScript library' },
  React: { name: 'React', category: 'JavaScript framework' },
  Vue: { name: 'Vue', category: 'JavaScript framework' },
  Angular: { name: 'Angular', category: 'JavaScript framework' },
  AngularJS: { name: 'AngularJS', category: 'JavaScript framework' },
  NextJS: { name: 'Next.js', category: 'JavaScript framework' },
  Nuxt: { name: 'Nuxt', category: 'JavaScript framework' },
  Lodash: { name: 'Lodash', category: 'JavaScript library' },
  Underscore: { name: 'Underscore', category: 'JavaScript library' },
  Moment: { name: 'Moment.js', category: 'JavaScript library' },
  Bootstrap: { name: 'Bootstrap', category: 'UI framework' },
  Modernizr: { name: 'Modernizr', category: 'JavaScript library' },
  D3: { name: 'D3', category: 'JavaScript library' },
  Handlebars: { name: 'Handlebars', category: 'JavaScript library' },
  Ember: { name: 'Ember.js', category: 'JavaScript framework' },
  Backbone: { name: 'Backbone.js', category: 'JavaScript framework' },
  Knockout: { name: 'Knockout', category: 'JavaScript framework' },
  Prototype: { name: 'Prototype', category: 'JavaScript library' },
  MooTools: { name: 'MooTools', category: 'JavaScript library' },
  DOMPurify: { name: 'DOMPurify', category: 'JavaScript library' },
  Alpine: { name: 'Alpine.js', category: 'JavaScript framework' },
  htmx: { name: 'htmx', category: 'JavaScript library' },
  Gatsby: { name: 'Gatsby', category: 'Static site generator' },
  Blazor: { name: 'Blazor', category: 'Web framework' },
  WordPress: { name: 'WordPress', category: 'CMS' },
  Shopify: { name: 'Shopify', category: 'E-commerce' },
  GoogleTagManager: { name: 'Google Tag Manager', category: 'Analytics' }
};

function extractAssetUrls(html) {
  const urls = [];
  const re = /<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let m;
  while ((m = re.exec(html)) !== null && urls.length < 300) urls.push(m[1]);
  return urls;
}

function decodeHtmlEntities(text) {
  const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—', middot: '·', copy: '©', reg: '®', trade: '™', hellip: '…', laquo: '«', raquo: '»' };
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, code) => {
    if (code[0] === '#') {
      const n = code[1].toLowerCase() === 'x' ? Number.parseInt(code.substring(2), 16) : Number.parseInt(code.substring(1), 10);
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : m;
    }
    return named[code.toLowerCase()] ?? m;
  });
}

function analyzeContent(html, pageUrl) {
  if (!html) return { title: null, scripts: { total: 0, external: 0, withoutSri: [] }, mixedContent: [], insecureForms: [], thirdPartyScriptHosts: [] };

  const page = new URL(pageUrl);
  const pageDomain = getRegistrableDomain(page.hostname);
  const rawTitle = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1];
  const title = rawTitle ? decodeHtmlEntities(rawTitle).replace(/\s+/g, ' ').trim().substring(0, 200) || null : null;

  const scripts = [...html.matchAll(/<script\b([^>]*)>/gi)].map((m) => m[1]);
  const external = [];
  const withoutSri = [];
  const thirdPartyHosts = new Set();
  const mixedContent = [];

  for (const attrs of scripts) {
    const src = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
    if (!src) continue;
    let abs;
    try {
      abs = new URL(src, page);
    } catch {
      continue;
    }
    external.push(abs.href);
    const isThirdParty = getRegistrableDomain(abs.hostname) !== pageDomain;
    if (isThirdParty) {
      thirdPartyHosts.add(abs.hostname);
      if (!/\bintegrity\s*=/i.test(attrs)) withoutSri.push(abs.href);
    }
    if (page.protocol === 'https:' && abs.protocol === 'http:') mixedContent.push(abs.href);
  }

  if (page.protocol === 'https:') {
    for (const m of html.matchAll(/<(?:link|img|iframe|source|video|audio)\b[^>]*?\b(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["']/gi)) {
      if (mixedContent.length < 20) mixedContent.push(m[1]);
    }
  }

  const insecureForms = [...html.matchAll(/<form\b[^>]*\baction\s*=\s*["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]).slice(0, 10);
  const hasPasswordField = /<input\b[^>]*type\s*=\s*["']password["']/i.test(html);

  return {
    title,
    scripts: { total: scripts.length, external: external.length, withoutSri: withoutSri.slice(0, 20) },
    mixedContent: [...new Set(mixedContent)].slice(0, 20),
    insecureForms,
    hasPasswordField,
    thirdPartyScriptHosts: [...thirdPartyHosts].slice(0, 40)
  };
}

// ---------------------------------------------------------------------------
// CDN detection
// ---------------------------------------------------------------------------

const CDN_SIGNATURES = [
  { name: 'Cloudflare', headers: ['cf-ray', 'cf-cache-status'], server: /cloudflare/i, cname: /cdn\.cloudflare\.net$|cloudflare/, asn: /cloudflare/i },
  { name: 'Amazon CloudFront', headers: ['x-amz-cf-id', 'x-amz-cf-pop'], server: /cloudfront/i, cname: /cloudfront\.net$/, via: /cloudfront/i },
  { name: 'Fastly', headers: ['x-fastly-request-id'], cname: /fastly(lb)?\.net$|fastly/, via: /varnish/i, servedBy: /cache-/i, asn: /fastly/i },
  { name: 'Akamai', headers: ['x-akamai-transformed', 'x-akamai-request-id', 'akamai-grn'], server: /akamai/i, cname: /akamai(edge|hd|technologies)?\.net$|edgekey\.net$|edgesuite\.net$|akamaized\.net$/, asn: /akamai/i },
  { name: 'Azure Front Door / Azure CDN', headers: ['x-azure-ref', 'x-fd-healthprobe'], cname: /azurefd\.net$|azureedge\.net$|trafficmanager\.net$|msecnd\.net$/ },
  { name: 'Google Cloud CDN', server: /^(gws|Google Frontend)$/i, via: /google/i, cname: /googlehosted\.com$|ghs\.google/ },
  { name: 'Vercel', headers: ['x-vercel-id', 'x-vercel-cache'], server: /vercel/i, cname: /vercel-dns\.com$|vercel\.app$/ },
  { name: 'Netlify', headers: ['x-nf-request-id'], server: /netlify/i, cname: /netlify(globalcdn)?\.(com|app)$/ },
  { name: 'Bunny CDN', server: /bunnycdn/i, cname: /b-cdn\.net$/ },
  { name: 'Imperva Incapsula', headers: ['x-iinfo'], cname: /incapdns\.net$/, cdnHeader: /incapsula/i },
  { name: 'Sucuri', headers: ['x-sucuri-id'], server: /sucuri/i },
  { name: 'StackPath / Highwinds', headers: ['x-hw'], cname: /stackpathdns\.com$|hwcdn\.net$/ },
  { name: 'Edgio / Edgecast', server: /^ECS|^ECAcc/i, cname: /edgecastcdn\.net$|systemcdn\.net$/ },
  { name: 'GitHub / GitHub Pages', headers: ['x-github-request-id'], server: /github\.com/i, cname: /github\.io$/ },
  { name: 'Fly.io', headers: ['fly-request-id'], server: /fly\/?/i, cname: /fly\.dev$/ },
  { name: 'KeyCDN', server: /keycdn/i, cname: /kxcdn\.com$/ },
  { name: 'CDN77', server: /cdn77/i, cname: /cdn77\.org$/ }
];

/**
 * Headers that Cloudflare adds to a Worker's own outbound fetch() responses. In production every
 * subrequest passes through Cloudflare, so these appear (e.g. cf-cache-status: DYNAMIC) even for
 * sites that do not use Cloudflare. They are only meaningful when the target is on Cloudflare IPs.
 */
const WORKER_INJECTED_HEADERS = ['cf-cache-status', 'cf-ray'];

const CACHE_STATUS_HEADERS = ['x-cache', 'x-cache-status', 'x-vercel-cache', 'x-nf-cache-status', 'cdn-cache', 'x-proxy-cache', 'x-drupal-cache', 'x-litespeed-cache', 'x-fastcgi-cache'];

function detectCdn(headers, cnames, asnNames, { behindCloudflare = false } = {}) {
  const providers = [];
  const server = headers?.get('server') || '';
  const via = headers?.get('via') || '';
  const servedBy = headers?.get('x-served-by') || '';
  const cdnHeader = headers?.get('x-cdn') || '';

  for (const sig of CDN_SIGNATURES) {
    const evidence = [];
    for (const h of sig.headers || []) {
      if (WORKER_INJECTED_HEADERS.includes(h) && !behindCloudflare) continue;
      if (headers?.get(h)) evidence.push(`header ${h}`);
    }
    if (sig.name === 'Cloudflare' && behindCloudflare) evidence.push('IP in Cloudflare range');
    if (sig.server && sig.server.test(server)) evidence.push(`Server: ${server}`);
    if (sig.via && sig.via.test(via)) evidence.push(`Via: ${via}`);
    if (sig.servedBy && sig.servedBy.test(servedBy)) evidence.push(`X-Served-By: ${servedBy}`);
    if (sig.cdnHeader && sig.cdnHeader.test(cdnHeader)) evidence.push(`X-CDN: ${cdnHeader}`);
    for (const c of cnames || []) if (sig.cname && sig.cname.test(c)) evidence.push(`CNAME ${c}`);
    for (const a of asnNames || []) if (sig.asn && a && sig.asn.test(a)) evidence.push(`ASN ${a}`);
    if (evidence.length) providers.push({ name: sig.name, evidence: [...new Set(evidence)] });
  }

  // Prefer the site's own cache header; cf-cache-status only counts when the site is actually on Cloudflare
  const cacheHeader = [...(behindCloudflare ? ['cf-cache-status'] : []), ...CACHE_STATUS_HEADERS].find((h) => headers?.get(h));
  return {
    detected: providers.length > 0,
    providers,
    cacheStatus: cacheHeader ? headers.get(cacheHeader).substring(0, 60) : null,
    cacheHeader: cacheHeader || null
  };
}

// ---------------------------------------------------------------------------
// TLS probing (raw ClientHello over cloudflare:sockets)
// ---------------------------------------------------------------------------

const TLS_VERSION_CODES = { tls1_0: 0x0301, tls1_1: 0x0302, tls1_2: 0x0303, tls1_3: 0x0304 };
const TLS_VERSION_NAMES = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
const HRR_RANDOM = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

const CIPHER_NAMES = {
  0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc02b: 'ECDHE-ECDSA-AES128-GCM-SHA256', 0xc02c: 'ECDHE-ECDSA-AES256-GCM-SHA384',
  0xc02f: 'ECDHE-RSA-AES128-GCM-SHA256', 0xc030: 'ECDHE-RSA-AES256-GCM-SHA384',
  0xcca8: 'ECDHE-RSA-CHACHA20-POLY1305', 0xcca9: 'ECDHE-ECDSA-CHACHA20-POLY1305',
  0xc023: 'ECDHE-ECDSA-AES128-SHA256', 0xc024: 'ECDHE-ECDSA-AES256-SHA384',
  0xc027: 'ECDHE-RSA-AES128-SHA256', 0xc028: 'ECDHE-RSA-AES256-SHA384',
  0xc009: 'ECDHE-ECDSA-AES128-SHA', 0xc00a: 'ECDHE-ECDSA-AES256-SHA',
  0xc013: 'ECDHE-RSA-AES128-SHA', 0xc014: 'ECDHE-RSA-AES256-SHA',
  0x0033: 'DHE-RSA-AES128-SHA', 0x0039: 'DHE-RSA-AES256-SHA',
  0x009c: 'AES128-GCM-SHA256', 0x009d: 'AES256-GCM-SHA384', 0x003c: 'AES128-SHA256', 0x003d: 'AES256-SHA256',
  0x002f: 'AES128-SHA', 0x0035: 'AES256-SHA', 0x000a: 'DES-CBC3-SHA'
};

const TLS12_CIPHERS = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc023, 0xc027, 0xc024, 0xc028, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009c, 0x009d, 0x003c, 0x003d, 0x002f, 0x0035, 0x000a, 0x00ff];
const LEGACY_CIPHERS = [0xc009, 0xc013, 0xc00a, 0xc014, 0x0033, 0x0039, 0x002f, 0x0035, 0x000a, 0x00ff];
const TLS13_CIPHERS = [0x1301, 0x1302, 0x1303, ...TLS12_CIPHERS.slice(0, 6)];

// Hybrid post-quantum key exchange groups (ML-KEM combined with a classical curve)
const PQ_GROUPS = { 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024' };

const u8 = (n) => [n & 0xff];
const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const u24 = (n) => [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
const withU8Len = (bytes) => [...u8(bytes.length), ...bytes];
const withU16Len = (bytes) => [...u16(bytes.length), ...bytes];
const extension = (type, data) => [...u16(type), ...withU16Len(data)];

/**
 * @param {boolean} [options.postQuantum] - TLS 1.3 only: offer nothing but post-quantum groups. The key_share
 *   is left empty, which makes a supporting server name its chosen group in a HelloRetryRequest (RFC 8446
 *   section 4.2.8), so no ML-KEM key has to be generated here.
 */
export function buildClientHello(hostname, versionKey, { postQuantum = false } = {}) {
  const isTls13 = versionKey === 'tls1_3';
  const clientVersion = isTls13 ? 0x0303 : TLS_VERSION_CODES[versionKey];
  const random = [...crypto.getRandomValues(new Uint8Array(32))];
  const sessionId = isTls13 ? [...crypto.getRandomValues(new Uint8Array(32))] : [];
  const ciphers = isTls13 ? TLS13_CIPHERS : versionKey === 'tls1_2' ? TLS12_CIPHERS : LEGACY_CIPHERS;

  const nameBytes = [...new TextEncoder().encode(hostname)];
  const extensions = [];
  if (!isIpLiteral(hostname)) {
    extensions.push(...extension(0x0000, withU16Len([0x00, ...withU16Len(nameBytes)])));
  }
  const groups = postQuantum ? Object.keys(PQ_GROUPS).map(Number) : [0x001d, 0x0017, 0x0018];
  extensions.push(...extension(0x000a, withU16Len(groups.flatMap(u16)))); // supported_groups
  extensions.push(...extension(0x000b, withU8Len([0x00]))); // ec_point_formats
  if (versionKey === 'tls1_2' || isTls13) {
    const sigAlgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201, 0x0203];
    extensions.push(...extension(0x000d, withU16Len(sigAlgs.flatMap(u16))));
    const alpn = ['h2', 'http/1.1'].flatMap((p) => withU8Len([...new TextEncoder().encode(p)]));
    extensions.push(...extension(0x0010, withU16Len(alpn)));
  }
  if (isTls13) {
    extensions.push(...extension(0x002b, withU8Len(u16(0x0304)))); // supported_versions: TLS 1.3 only
    const keyShare = postQuantum ? [] : [...u16(0x001d), ...withU16Len([...crypto.getRandomValues(new Uint8Array(32))])];
    extensions.push(...extension(0x0033, withU16Len(keyShare))); // key_share (x25519, or none for the post-quantum probe)
    extensions.push(...extension(0x002d, withU8Len([0x01]))); // psk_key_exchange_modes
  }
  extensions.push(...extension(0xff01, [0x00])); // renegotiation_info

  const body = [
    ...u16(clientVersion),
    ...random,
    ...withU8Len(sessionId),
    ...withU16Len(ciphers.flatMap(u16)),
    ...withU8Len([0x00]), // compression: null
    ...withU16Len(extensions)
  ];
  const handshake = [0x01, ...u24(body.length), ...body];
  return new Uint8Array([0x16, ...u16(0x0301), ...u16(handshake.length), ...handshake]);
}

function parseServerHello(body) {
  let p = 0;
  const legacyVersion = (body[p] << 8) | body[p + 1];
  p += 2;
  const random = [...body.subarray(p, p + 32)].map((b) => b.toString(16).padStart(2, '0')).join('');
  p += 32;
  const sidLen = body[p];
  p += 1 + sidLen;
  const cipher = (body[p] << 8) | body[p + 1];
  p += 3; // cipher + compression
  let selectedVersion = null;
  let alpn = null;
  let group = null;
  if (p + 2 <= body.length) {
    const extEnd = p + 2 + ((body[p] << 8) | body[p + 1]);
    p += 2;
    while (p + 4 <= extEnd) {
      const type = (body[p] << 8) | body[p + 1];
      const len = (body[p + 2] << 8) | body[p + 3];
      const data = body.subarray(p + 4, p + 4 + len);
      if (type === 0x002b && len >= 2) selectedVersion = (data[0] << 8) | data[1];
      if (type === 0x0033 && len >= 2) group = (data[0] << 8) | data[1];
      if (type === 0x0010 && len >= 3) alpn = new TextDecoder().decode(data.subarray(3, 3 + data[2]));
      p += 4 + len;
    }
  }
  return {
    version: selectedVersion || legacyVersion,
    cipher,
    alpn,
    group,
    helloRetryRequest: random === HRR_RANDOM
  };
}

function parseCertificateMessage(body) {
  const certs = [];
  let p = 3; // total length (u24)
  while (p + 3 <= body.length && certs.length < 6) {
    const len = (body[p] << 16) | (body[p + 1] << 8) | body[p + 2];
    p += 3;
    certs.push(body.slice(p, p + len));
    p += len;
  }
  return certs;
}

async function tlsHandshakeProbe(connect, hostname, port, versionKey, helloOptions) {
  // Hard cap covering the TCP connect too: a filtered port can otherwise hang until the OS connect timeout
  let socket;
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => {
      try { socket?.close(); } catch { /* ignore */ }
      resolve({ version: versionKey, supported: false, error: `No TLS response on port ${port} within ${SCAN_LIMITS.tlsTimeoutMs / 1000}s (port closed or filtered)` });
    }, SCAN_LIMITS.tlsTimeoutMs);
  });
  const probe = runTlsHandshakeProbe(connect, hostname, port, versionKey, (s) => { socket = s; }, helloOptions);
  try {
    return await Promise.race([probe, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

async function runTlsHandshakeProbe(connect, hostname, port, versionKey, onSocket, helloOptions) {
  const result = { version: versionKey, supported: false };
  let socket;
  try {
    socket = connect({ hostname, port }, { secureTransport: 'off', allowHalfOpen: false });
    onSocket(socket);
    if (socket.opened) await socket.opened; // surfaces connect failures as a clear error instead of a cancelled stream
    const writer = socket.writable.getWriter();
    await writer.write(buildClientHello(hostname, versionKey, helloOptions));
    writer.releaseLock();

    const reader = socket.readable.getReader();
    const deadline = Date.now() + SCAN_LIMITS.tlsTimeoutMs;
    let recordBuf = new Uint8Array(0);
    let handshakeBuf = new Uint8Array(0);
    let received = 0;
    let done = false;

    while (!done) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error('TLS handshake timed out');
      let timer;
      const chunk = await Promise.race([
        reader.read(),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('TLS handshake timed out')), remaining); })
      ]).finally(() => clearTimeout(timer));
      if (chunk.done) break;
      received += chunk.value.length;
      if (received > 262_144) break;
      recordBuf = concatBytes(recordBuf, chunk.value);

      while (recordBuf.length >= 5 && !done) {
        const type = recordBuf[0];
        const len = (recordBuf[3] << 8) | recordBuf[4];
        if (recordBuf.length < 5 + len) break;
        const payload = recordBuf.subarray(5, 5 + len);
        recordBuf = recordBuf.slice(5 + len);

        if (type === 0x15) {
          result.alert = { level: payload[0], description: payload[1] };
          done = true;
        } else if (type === 0x16) {
          handshakeBuf = concatBytes(handshakeBuf, payload);
          while (handshakeBuf.length >= 4 && !done) {
            const msgType = handshakeBuf[0];
            const msgLen = (handshakeBuf[1] << 16) | (handshakeBuf[2] << 8) | handshakeBuf[3];
            if (handshakeBuf.length < 4 + msgLen) break;
            const msg = handshakeBuf.subarray(4, 4 + msgLen);
            handshakeBuf = handshakeBuf.slice(4 + msgLen);
            if (msgType === 2) {
              const hello = parseServerHello(msg);
              result.negotiatedVersion = TLS_VERSION_NAMES[hello.version] || `0x${hello.version.toString(16)}`;
              result.supported = hello.version === TLS_VERSION_CODES[versionKey];
              result.cipherSuite = CIPHER_NAMES[hello.cipher] || `0x${hello.cipher.toString(16).padStart(4, '0')}`;
              result.alpn = hello.alpn;
              result.group = hello.group;
              result.helloRetryRequest = hello.helloRetryRequest;
              if (hello.version === 0x0304 || !result.supported) done = true; // rest of TLS 1.3 handshake is encrypted
            } else if (msgType === 11) {
              result.certificates = parseCertificateMessage(msg);
              done = true;
            } else if (msgType === 14) {
              done = true;
            }
          }
        } else {
          done = true; // ChangeCipherSpec / application data
        }
      }
    }
    try { reader.releaseLock(); } catch { /* ignore */ }
    if (!result.negotiatedVersion && !result.alert) result.error = 'Connection closed without a ServerHello';
  } catch (error) {
    result.error = error.message;
  } finally {
    try { await socket?.close(); } catch { /* ignore */ }
  }
  return result;
}

/**
 * Translate low-level socket errors into something a user can act on.
 */
function describeTlsProbeError(err, port) {
  const message = String(err || '');
  if (/proxy request failed|cannot connect to the specified address|prohibited|not allowed/i.test(message)) {
    return 'Cloudflare Workers is not permitted to open raw TCP connections to this address (typically a Cloudflare-proxied host), so TLS versions could not be probed directly';
  }
  if (/stream was cancell?ed|connection (was )?(reset|closed)|ECONNRESET|EPIPE|network connection lost/i.test(message)) {
    return `The TLS probe connection on port ${port} was closed before the server answered (the host or an intermediary refused raw TLS probing)`;
  }
  if (/ECONNREFUSED|refused/i.test(message)) return `Connection refused on port ${port}: no HTTPS listener`;
  if (/ENOTFOUND|EAI_AGAIN|DNS/i.test(message)) return `Could not resolve the host for TLS probing`;
  return message || `No TLS response on port ${port}`;
}

/**
 * Ask the server for a post-quantum key exchange directly, offering no other kind.
 * `tls13` is the result of the ordinary TLS 1.3 probe.
 */
async function probePostQuantum(connect, hostname, port, tls13) {
  const source = 'tls-probe';
  if (!tls13.supported) {
    if (tls13.negotiatedVersion || tls13.alert?.description === 70) {
      return { status: 'not-supported', source, detail: 'Post-quantum key exchange needs TLS 1.3, which the server does not support' };
    }
    if (!tls13.alert) return { status: 'unknown', source, detail: 'The server did not answer the TLS 1.3 probe' };
  }
  const probe = await tlsHandshakeProbe(connect, hostname, port, 'tls1_3', { postQuantum: true });
  if (probe.supported && PQ_GROUPS[probe.group]) {
    return { status: 'supported', group: PQ_GROUPS[probe.group], source, detail: 'The server accepted a post-quantum key exchange' };
  }
  // handshake_failure / insufficient_security: nothing in common with the groups offered
  if ([40, 71].includes(probe.alert?.description)) {
    return { status: 'not-supported', source, detail: 'The server refused a post-quantum-only connection' };
  }
  return { status: 'unknown', source, detail: 'The server gave no clear answer to the post-quantum probe' };
}

/**
 * Combine the direct probe with what the rendering browser negotiated.
 *
 * The browser offers classical groups too, so a classical connection alone does not show that the server
 * lacks post-quantum support, and the hosted browser might not offer it at all. That only counts as
 * "not supported" when the same browser made a post-quantum connection to some other host.
 *
 * @param {object|null} probed - result of probePostQuantum()
 * @param {Map|null} connections - "host:port" -> { protocol, group } seen by the browser
 */
function resolvePostQuantum(probed, connections, hostname, port) {
  const isPq = (group) => /MLKEM/i.test(group || '');
  const result = (r) => ({ status: 'unknown', group: null, protocol: null, source: null, detail: null, ...r });
  const seen = connections?.get(`${hostname}:${port}`);

  if (isPq(seen?.group)) {
    return result({ status: 'supported', group: seen.group, protocol: seen.protocol, source: 'browser', detail: 'The scanning browser connected with a post-quantum key exchange' });
  }
  if (probed && probed.status !== 'unknown') return result(probed);
  if (seen) {
    const using = { group: seen.group || null, protocol: seen.protocol, source: 'browser' };
    if (/^(TLS 1(\.[012])?|SSL.*)$/.test(seen.protocol || '')) {
      return result({ ...using, status: 'not-supported', detail: `The server chose ${seen.protocol}; post-quantum key exchange needs TLS 1.3` });
    }
    if ([...connections.values()].some((c) => isPq(c.group))) {
      return result({ ...using, status: 'not-supported', detail: `The server chose ${seen.group || 'a classical key exchange'} although the browser offers post-quantum` });
    }
    return result({ ...using, detail: `The scanning browser connected with ${seen.group || 'a classical key exchange'}, but it could not be confirmed that it offers post-quantum` });
  }
  return result({ detail: probed?.detail || 'The key exchange could not be tested for this site' });
}

/**
 * Describe the connection the rendering browser made. Used when the direct probes could not run:
 * it shows the version the site prefers, not every version it accepts.
 */
function describeBrowserTls(connection) {
  if (!connection?.protocol) return null;
  const quic = connection.protocol === 'QUIC';
  return {
    version: quic ? 'TLS 1.3' : connection.protocol, // HTTP/3 (QUIC) always uses TLS 1.3
    transport: quic ? 'QUIC' : 'TCP',
    cipher: connection.cipher || null
  };
}

/**
 * QUIC (HTTP/3) support. Workers cannot send UDP, so only the rendering browser can confirm it.
 * Browsers often use TCP for the first visit, so "advertised" does not mean QUIC is broken.
 *
 * @param {Map|null} options.connections - connections made by the browser, by "host:port"
 * @param {string[]} options.keys - the "host:port" keys that belong to the scanned site
 * @param {boolean} options.responded - whether any response headers were seen
 */
function describeQuic({ connections, keys, altSvc, dnsAlpn, responded }) {
  const advertisedBy = [
    ...(/\bh3(-\d+)?=/.test(altSvc || '') ? ['Alt-Svc header'] : []),
    ...(dnsAlpn?.some((p) => /^h3/.test(p)) ? ['DNS HTTPS record'] : [])
  ];
  if (keys.some((key) => connections?.get(key)?.quic)) {
    return { status: 'confirmed', advertisedBy, detail: 'The scanning browser connected over QUIC' };
  }
  if (advertisedBy.length) {
    return {
      status: 'advertised',
      advertisedBy,
      detail: `Offered in the ${advertisedBy.join(' and ')}, but ${connections?.size ? 'the scanning browser connected over TCP' : 'not tested because the page was not opened in a browser'}`
    };
  }
  return responded
    ? { status: 'not-advertised', advertisedBy, detail: 'The site does not offer HTTP/3' }
    : { status: 'unknown', advertisedBy, detail: 'The site did not respond, so QUIC support could not be checked' };
}

function parseBrowserCertificates(certificates, hostname) {
  if (!certificates?.length) return null;
  try {
    const chain = certificates.slice(0, 6).map((b64) => parseX509(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
    return {
      certificate: { ...chain[0], hostnameMatch: certificateMatchesHost(chain[0], hostname), chainLength: chain.length, source: 'browser' },
      chain: chain.slice(1).map((c) => ({ subject: c.subject?.CN || c.subjectString, issuer: c.issuer?.CN || c.issuerString, validTo: c.validTo }))
    };
  } catch {
    return null;
  }
}

async function probeTls(connect, hostname, port, { skipReason } = {}) {
  if (skipReason) {
    return { probed: false, error: skipReason };
  }
  if (!connect) {
    return { probed: false, error: 'Raw socket support (cloudflare:sockets) is not available in this runtime' };
  }

  const keys = ['tls1_3', 'tls1_2', 'tls1_1', 'tls1_0'];
  const probes = await Promise.all(keys.map((k) => tlsHandshakeProbe(connect, hostname, port, k)));
  const byKey = Object.fromEntries(keys.map((k, i) => [k, probes[i]]));

  const anyResponse = probes.some((p) => p.negotiatedVersion || p.alert);
  if (!anyResponse) {
    const rawError = probes.find((p) => p.error)?.error;
    return {
      probed: false,
      error: describeTlsProbeError(rawError, port),
      rawError: rawError || null
    };
  }

  const postQuantum = await probePostQuantum(connect, hostname, port, byKey.tls1_3);

  const certSource = byKey.tls1_2.certificates?.length ? byKey.tls1_2 : byKey.tls1_1.certificates?.length ? byKey.tls1_1 : byKey.tls1_0;
  let certificate = null;
  let chain = [];
  if (certSource?.certificates?.length) {
    try {
      chain = certSource.certificates.map(parseX509);
      certificate = { ...chain[0], hostnameMatch: certificateMatchesHost(chain[0], hostname), chainLength: chain.length, source: 'tls-handshake' };
    } catch (error) {
      certificate = { error: `Failed to parse certificate: ${error.message}` };
    }
  }

  return {
    probed: true,
    versions: Object.fromEntries(keys.map((k) => [k, byKey[k].supported])),
    preferredCipher: byKey.tls1_3.supported ? byKey.tls1_3.cipherSuite : byKey.tls1_2.cipherSuite || null,
    tls12Cipher: byKey.tls1_2.supported ? byKey.tls1_2.cipherSuite : null,
    alpn: byKey.tls1_2.alpn || null,
    postQuantum,
    certificate,
    chain: chain.slice(1).map((c) => ({ subject: c.subject?.CN || c.subjectString, issuer: c.issuer?.CN || c.issuerString, validTo: c.validTo })),
    certificateNote: certificate ? null : 'Server only accepts TLS 1.3, where the certificate is encrypted; certificate details unavailable from the probe',
    probes: probes.map((p) => ({ version: p.version, supported: p.supported, negotiated: p.negotiatedVersion || null, cipher: p.cipherSuite || null, alert: p.alert ? TLS_ALERTS[p.alert.description] || `alert ${p.alert.description}` : null, error: p.error || null }))
  };
}

const TLS_ALERTS = { 40: 'handshake_failure', 47: 'illegal_parameter', 50: 'decode_error', 70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error', 86: 'inappropriate_fallback', 112: 'unrecognized_name' };

// ---------------------------------------------------------------------------
// Cloudflare IP ranges (https://www.cloudflare.com/ips/) - Workers sockets cannot connect to these
// ---------------------------------------------------------------------------

const CLOUDFLARE_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
  '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
  '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
  '2a06:98c0::/29', '2c0f:f248::/32'
];

function ipToBigInt(ip) {
  if (ip.includes(':')) {
    const [head, tail = ''] = ip.toLowerCase().split('::');
    const h = head ? head.split(':') : [];
    const t = tail ? tail.split(':') : [];
    const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
    if (groups.length !== 8) return null;
    return { value: groups.reduce((acc, g) => (acc << 16n) + BigInt(Number.parseInt(g || '0', 16)), 0n), bits: 128 };
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return { value: parts.reduce((acc, n) => (acc << 8n) + BigInt(n), 0n), bits: 32 };
}

export function isIpInCidr(ip, cidr) {
  const [range, prefixStr] = cidr.split('/');
  const a = ipToBigInt(ip);
  const b = ipToBigInt(range);
  const prefix = Number.parseInt(prefixStr, 10);
  if (!a || !b || a.bits !== b.bits) return false;
  const shift = BigInt(a.bits - prefix);
  return (a.value >> shift) === (b.value >> shift);
}

export function isCloudflareIp(ip) {
  return CLOUDFLARE_RANGES.some((cidr) => isIpInCidr(ip, cidr));
}

// ---------------------------------------------------------------------------
// Certificate Transparency fallback (Cert Spotter API)
// ---------------------------------------------------------------------------

/**
 * Most recent unexpired, unrevoked certificate for the exact hostname from public CT logs.
 * Used when a live TLS handshake cannot be inspected (Cloudflare-proxied or TLS 1.3-only hosts).
 */
async function lookupCtCertificate(hostname) {
  if (isIpLiteral(hostname)) return { certificate: null, error: 'Certificate Transparency lookup is not available for IP addresses' };
  try {
    const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(hostname)}&expand=dns_names&expand=issuer&expand=cert`;
    const res = await fetchWithTimeout(url, { headers: { Accept: 'application/json', 'User-Agent': SCANNER_USER_AGENT } }, 8000);
    if (!res.ok) return { certificate: null, error: `Certificate Transparency lookup failed: HTTP ${res.status}` };
    const { text } = await readBodyLimited(res, 2_000_000);
    const issuances = JSON.parse(text);
    const now = Date.now();
    const candidates = (Array.isArray(issuances) ? issuances : [])
      .filter((i) => !i.revoked && i.cert?.data && new Date(i.not_before).getTime() <= now && new Date(i.not_after).getTime() > now)
      .filter((i) => certificateMatchesHost({ subjectAltNames: i.dns_names || [] }, hostname))
      .sort((x, y) => new Date(y.not_before) - new Date(x.not_before));
    if (!candidates.length) return { certificate: null, error: 'No current certificate for this hostname found in Certificate Transparency logs' };

    const latest = candidates[0];
    const der = Uint8Array.from(atob(latest.cert.data), (c) => c.charCodeAt(0));
    const parsed = parseX509(der);
    return {
      certificate: {
        ...parsed,
        hostnameMatch: certificateMatchesHost(parsed, hostname),
        chainLength: null,
        source: 'certificate-transparency',
        issuerFriendlyName: latest.issuer?.friendly_name || null,
        currentCertificatesInLogs: candidates.length
      },
      error: null
    };
  } catch (error) {
    return { certificate: null, error: `Certificate Transparency lookup failed: ${error.message}` };
  }
}

// ---------------------------------------------------------------------------
// Minimal X.509 DER parser
// ---------------------------------------------------------------------------

function derRead(bytes, pos) {
  const tag = bytes[pos];
  let len = bytes[pos + 1];
  let header = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 2 + i];
    header = 2 + n;
  }
  const start = pos + header;
  if (start + len > bytes.length) throw new Error('DER length out of range');
  return { tag, start, end: start + len };
}

function derChildren(bytes, node) {
  const out = [];
  let p = node.start;
  while (p < node.end) {
    const child = derRead(bytes, p);
    out.push(child);
    p = child.end;
  }
  return out;
}

function derOid(bytes, node) {
  const b = bytes.subarray(node.start, node.end);
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let value = 0;
  for (let i = 1; i < b.length; i++) {
    value = value * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

function derString(bytes, node) {
  const b = bytes.subarray(node.start, node.end);
  if (node.tag === 0x1e) {
    let s = '';
    for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode((b[i] << 8) | b[i + 1]);
    return s;
  }
  return new TextDecoder('utf-8').decode(b);
}

function derTime(bytes, node) {
  const s = derString(bytes, node);
  let y;
  let rest;
  if (node.tag === 0x17) {
    const yy = Number.parseInt(s.substring(0, 2), 10);
    y = yy < 50 ? 2000 + yy : 1900 + yy;
    rest = s.substring(2);
  } else {
    y = Number.parseInt(s.substring(0, 4), 10);
    rest = s.substring(4);
  }
  const [mo, d, h, mi, se] = [0, 2, 4, 6, 8].map((i) => Number.parseInt(rest.substring(i, i + 2) || '0', 10));
  return new Date(Date.UTC(y, mo - 1, d, h, mi, se)).toISOString();
}

const NAME_OIDS = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST' };
const SIG_ALG_OIDS = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512', '1.3.101.112': 'Ed25519'
};
const CURVE_OIDS = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };

function parseName(bytes, node) {
  const attrs = {};
  const parts = [];
  for (const set of derChildren(bytes, node)) {
    for (const seq of derChildren(bytes, set)) {
      const [oidNode, valueNode] = derChildren(bytes, seq);
      const key = NAME_OIDS[derOid(bytes, oidNode)];
      if (!key) continue;
      const value = derString(bytes, valueNode);
      if (!attrs[key]) attrs[key] = value;
      parts.push(`${key}=${value}`);
    }
  }
  return { attrs, string: parts.join(', ') };
}

export function parseX509(der) {
  const cert = derRead(der, 0);
  const [tbs, sigAlg] = derChildren(der, cert);
  const tbsParts = derChildren(der, tbs);
  let i = 0;
  if (tbsParts[0].tag === 0xa0) i++; // explicit version
  const serialNode = tbsParts[i++];
  i++; // signature algorithm (inner)
  const issuer = parseName(der, tbsParts[i++]);
  const [notBefore, notAfter] = derChildren(der, tbsParts[i++]);
  const subject = parseName(der, tbsParts[i++]);
  const spki = tbsParts[i++];

  // Public key
  const [algSeq, bitString] = derChildren(der, spki);
  const [algOidNode, algParam] = derChildren(der, algSeq);
  const keyOid = derOid(der, algOidNode);
  let keyAlgorithm = keyOid;
  let keySize = null;
  if (keyOid === '1.2.840.113549.1.1.1') {
    keyAlgorithm = 'RSA';
    const rsaSeq = derRead(der, bitString.start + 1);
    const modulus = derChildren(der, rsaSeq)[0];
    let first = modulus.start;
    while (der[first] === 0 && first < modulus.end) first++;
    keySize = (modulus.end - first) * 8 - Math.clz32(der[first]) + 24;
  } else if (keyOid === '1.2.840.10045.2.1') {
    const curve = algParam && algParam.tag === 0x06 ? CURVE_OIDS[derOid(der, algParam)] : null;
    keyAlgorithm = `EC${curve ? ` (${curve})` : ''}`;
    keySize = curve ? Number.parseInt(curve.substring(2), 10) : null;
  } else if (keyOid === '1.3.101.112') {
    keyAlgorithm = 'Ed25519';
    keySize = 256;
  }

  // Extensions: subjectAltName
  const sans = [];
  for (const part of tbsParts.slice(i)) {
    if (part.tag !== 0xa3) continue;
    const extSeq = derChildren(der, part)[0];
    for (const ext of derChildren(der, extSeq)) {
      const extParts = derChildren(der, ext);
      if (derOid(der, extParts[0]) !== '2.5.29.17') continue;
      const octet = extParts[extParts.length - 1];
      const sanSeq = derRead(der, octet.start);
      for (const name of derChildren(der, sanSeq)) {
        if (name.tag === 0x82) sans.push(new TextDecoder().decode(der.subarray(name.start, name.end)));
        if (name.tag === 0x87 && name.end - name.start === 4) sans.push([...der.subarray(name.start, name.end)].join('.'));
      }
    }
  }

  const validFrom = derTime(der, notBefore);
  const validTo = derTime(der, notAfter);
  const now = Date.now();
  return {
    subject: subject.attrs,
    subjectString: subject.string,
    issuer: issuer.attrs,
    issuerString: issuer.string,
    serialNumber: [...der.subarray(serialNode.start, serialNode.end)].map((b) => b.toString(16).padStart(2, '0')).join(':'),
    validFrom,
    validTo,
    daysRemaining: Math.floor((new Date(validTo).getTime() - now) / 86_400_000),
    expired: new Date(validTo).getTime() < now,
    notYetValid: new Date(validFrom).getTime() > now,
    signatureAlgorithm: SIG_ALG_OIDS[derOid(der, derChildren(der, sigAlg)[0])] || derOid(der, derChildren(der, sigAlg)[0]),
    keyAlgorithm,
    keySize,
    subjectAltNames: sans.slice(0, 50),
    selfSigned: subject.string === issuer.string
  };
}

function certificateMatchesHost(cert, hostname) {
  const host = hostname.toLowerCase();
  const names = cert.subjectAltNames?.length ? cert.subjectAltNames : [cert.subject?.CN].filter(Boolean);
  return names.some((n) => {
    const name = n.toLowerCase();
    if (name === host) return true;
    if (name.startsWith('*.')) {
      const suffix = name.substring(1);
      return host.endsWith(suffix) && host.split('.').length === name.split('.').length;
    }
    return false;
  });
}

// ---------------------------------------------------------------------------
// Network: ASN + abuse score for resolved IPs
// ---------------------------------------------------------------------------

async function lookupIpIntel(ips, { radarApiUrl, radarToken, abuseApiUrl, abuseApiKey }) {
  const selected = ips.slice(0, SCAN_LIMITS.maxIpLookups);
  const firstV4 = selected.find((ip) => !ip.includes(':'));

  const radar = await Promise.all(selected.map(async (ip) => {
    if (!radarToken || radarToken.includes('WILL_BE_INJECTED')) return null;
    try {
      const res = await fetchWithTimeout(`${radarApiUrl}?ip=${encodeURIComponent(ip)}`, {
        headers: { Authorization: `Bearer ${radarToken}`, 'User-Agent': 'Albatross-Worker/1.0' },
        cf: { cacheTtl: 3600, cacheEverything: true }
      }, 5000);
      if (!res.ok) return null;
      const json = await res.json();
      return json.result?.asn || null;
    } catch {
      return null;
    }
  }));

  let abuse = null;
  if (firstV4 && abuseApiKey && !abuseApiKey.includes('WILL_BE_INJECTED')) {
    try {
      const res = await fetchWithTimeout(`${abuseApiUrl}?ipAddress=${encodeURIComponent(firstV4)}&maxAgeInDays=90`, {
        headers: { Key: abuseApiKey, Accept: 'application/json', 'User-Agent': 'Albatross-Worker/1.0' },
        cf: { cacheTtl: 300, cacheEverything: true }
      }, 5000);
      if (res.ok) abuse = (await res.json()).data || null;
    } catch { /* ignore */ }
  }

  return selected.map((ip, idx) => ({
    ip,
    version: ip.includes(':') ? 6 : 4,
    asn: radar[idx]?.asn ?? null,
    asnName: radar[idx]?.name || radar[idx]?.aka || null,
    asnOrg: radar[idx]?.orgName || null,
    country: radar[idx]?.country || (ip === firstV4 ? abuse?.countryCode : null) || null,
    ...(ip === firstV4 && abuse ? {
      abuseConfidenceScore: abuse.abuseConfidenceScore,
      abuseTotalReports: abuse.totalReports,
      isp: abuse.isp,
      usageType: abuse.usageType
    } : {})
  }));
}

// ---------------------------------------------------------------------------
// Screenshot (Cloudflare Browser Rendering)
// ---------------------------------------------------------------------------

/* Runs inside the page via page.evaluate - must be self-contained.
 * Finds elements that load a URL while being invisible to the visitor: zero/1px images and iframes,
 * elements hidden with CSS or positioned off-screen, and prefetch/prerender link hints.
 */
function detectHiddenElements() {
  const out = [];
  const vw = window.innerWidth;
  const vh = Math.max(document.documentElement.scrollHeight, window.innerHeight);
  const isHidden = (el) => {
    const r = el.getBoundingClientRect();
    const cs = window.getComputedStyle(el);
    const reasons = [];
    if (r.width <= 2 || r.height <= 2) reasons.push(`${Math.round(r.width)}x${Math.round(r.height)}px`);
    if (cs.display === 'none') reasons.push('display:none');
    if (cs.visibility === 'hidden') reasons.push('visibility:hidden');
    if (Number.parseFloat(cs.opacity) === 0) reasons.push('opacity:0');
    if (r.right < 0 || r.bottom < 0 || r.left > vw + 100 || r.top > vh + 100) reasons.push('off-screen');
    let p = el.parentElement;
    for (let i = 0; p && i < 6; i++, p = p.parentElement) {
      const pcs = window.getComputedStyle(p);
      if (pcs.display === 'none' || pcs.visibility === 'hidden') { reasons.push('hidden parent'); break; }
    }
    return reasons;
  };
  document.querySelectorAll('img[src], iframe[src], frame[src], embed[src], object[data], video[src], audio[src], source[src]').forEach((el) => {
    if (out.length >= 300) return;
    const src = el.src || el.data || el.getAttribute('src') || el.getAttribute('data');
    if (!src || !/^https?:/i.test(src)) return;
    const reasons = isHidden(el);
    if (reasons.length) out.push({ tag: el.tagName.toLowerCase(), url: src, reasons });
  });
  document.querySelectorAll('link[rel~="prefetch"][href], link[rel~="prerender"][href], link[rel~="preload"][href]').forEach((el) => {
    if (out.length >= 300) return;
    if (/^https?:/i.test(el.href)) out.push({ tag: `link rel=${el.rel}`, url: el.href, reasons: ['resource hint'] });
  });
  return out;
}

/* Runs inside the page via page.evaluate - must be self-contained.
 * Script and stylesheet elements in the rendered DOM (including ones injected by JavaScript)
 * with their Subresource Integrity / crossorigin attributes.
 */
function detectResourceElements() {
  const out = [];
  document.querySelectorAll('script[src]').forEach((el) => {
    if (out.length < 400 && /^https?:/i.test(el.src)) out.push({ kind: 'script', url: el.src, integrity: !!el.integrity, crossorigin: el.crossOrigin || null, async: el.async, defer: el.defer, type: el.type || null });
  });
  document.querySelectorAll('link[rel~="stylesheet"][href]').forEach((el) => {
    if (out.length < 400 && /^https?:/i.test(el.href)) out.push({ kind: 'stylesheet', url: el.href, integrity: !!el.integrity, crossorigin: el.crossOrigin || null });
  });
  return out;
}

/* Runs inside the page via page.evaluate - must be self-contained */
function detectRuntimeLibraries() {
  const r = {};
  const w = window;
  const set = (k, fn) => {
    try {
      const v = fn();
      if (v) r[k] = typeof v === 'string' ? v : 'detected';
    } catch (e) { /* ignore */ }
  };
  set('jQuery', () => w.jQuery && w.jQuery.fn && w.jQuery.fn.jquery);
  set('jQueryUI', () => w.jQuery && w.jQuery.ui && w.jQuery.ui.version);
  set('React', () => (w.React && w.React.version) || (document.querySelector('[data-reactroot]') || (w.__REACT_DEVTOOLS_GLOBAL_HOOK__ && w.__REACT_DEVTOOLS_GLOBAL_HOOK__.renderers && w.__REACT_DEVTOOLS_GLOBAL_HOOK__.renderers.size) ? true : null));
  set('Vue', () => (w.Vue && w.Vue.version) || (document.querySelector('[data-v-app]') && document.querySelector('[data-v-app]').__vue_app__ && document.querySelector('[data-v-app]').__vue_app__.version));
  set('Angular', () => document.querySelector('[ng-version]') && document.querySelector('[ng-version]').getAttribute('ng-version'));
  set('AngularJS', () => w.angular && w.angular.version && w.angular.version.full);
  set('NextJS', () => (w.next && w.next.version) || (w.__NEXT_DATA__ ? true : null));
  set('Nuxt', () => w.__NUXT__ || w.$nuxt ? true : null);
  set('Lodash', () => w._ && typeof w._.chunk === 'function' && w._.VERSION);
  set('Underscore', () => w._ && typeof w._.chunk !== 'function' && w._.VERSION);
  set('Moment', () => w.moment && w.moment.version);
  set('Bootstrap', () => (w.bootstrap && w.bootstrap.Tooltip && w.bootstrap.Tooltip.VERSION) || (w.jQuery && w.jQuery.fn && w.jQuery.fn.tooltip && w.jQuery.fn.tooltip.Constructor && w.jQuery.fn.tooltip.Constructor.VERSION));
  set('Modernizr', () => w.Modernizr && (w.Modernizr._version || true));
  set('D3', () => w.d3 && w.d3.version);
  set('Handlebars', () => w.Handlebars && w.Handlebars.VERSION);
  set('Ember', () => w.Ember && w.Ember.VERSION);
  set('Backbone', () => w.Backbone && w.Backbone.VERSION);
  set('Knockout', () => w.ko && w.ko.version);
  set('Prototype', () => w.Prototype && w.Prototype.Version);
  set('MooTools', () => w.MooTools && w.MooTools.version);
  set('DOMPurify', () => w.DOMPurify && w.DOMPurify.version);
  set('Alpine', () => w.Alpine && (w.Alpine.version || true));
  set('htmx', () => w.htmx && (w.htmx.version || true));
  set('Gatsby', () => w.___gatsby ? true : null);
  set('Blazor', () => w.Blazor ? true : null);
  set('WordPress', () => w.wp && w.wp.i18n ? true : null);
  set('Shopify', () => w.Shopify ? true : null);
  set('GoogleTagManager', () => w.google_tag_manager ? true : null);
  return r;
}

async function captureScreenshot(puppeteer, env, url, targetDomain) {
  if (!puppeteer || !env?.BROWSER) {
    return { success: false, error: 'Screenshot unavailable: Browser Rendering binding (BROWSER) is not configured on this worker' };
  }
  const budgetMs = SCAN_LIMITS.screenshotTimeoutMs + 15_000; // navigation + browser launch / capture overhead
  const holder = {};
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => {
      holder.browser?.close().catch(() => {});
      resolve({ success: false, error: `Screenshot timed out after ${budgetMs / 1000}s` });
    }, budgetMs);
  });
  try {
    return await Promise.race([renderPage(puppeteer, env, url, targetDomain, holder), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

async function renderPage(puppeteer, env, url, targetDomain, holder) {
  let browser;
  try {
    browser = await puppeteer.launch(env.BROWSER);
    holder.browser = browser;
    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });

    const requests = [];
    page.on('request', (req) => {
      const reqUrl = req.url();
      if (requests.length >= 400 || !/^https?:/i.test(reqUrl)) return;
      let mainFrame = true;
      try { mainFrame = req.frame() === page.mainFrame(); } catch { /* frame detached */ }
      let navigation = false;
      try { navigation = req.isNavigationRequest(); } catch { /* ignore */ }
      requests.push({ url: reqUrl, type: req.resourceType(), navigation, mainFrame });
    });

    // Key exchange negotiated with each host, including redirect hops
    const connections = new Map();
    const recordConnection = (res) => {
      const d = res?.securityDetails;
      if (!d || connections.size >= 200) return;
      try {
        const u = new URL(res.url);
        if (u.protocol !== 'https:') return;
        const key = `${u.hostname.replace(/^\[|\]$/g, '').toLowerCase()}:${u.port || 443}`;
        const previous = connections.get(key);
        // A host can be reached over both TCP and QUIC: keep a post-quantum connection if there was one
        const quic = previous?.quic || d.protocol === 'QUIC';
        if (previous && /MLKEM/i.test(previous.group || '')) {
          previous.quic = quic;
          return;
        }
        connections.set(key, { protocol: d.protocol || null, group: d.keyExchangeGroup || null, cipher: d.cipher || null, quic });
      } catch { /* not a URL */ }
    };

    // Actual transfer sizes from the DevTools protocol (Content-Length is often absent for compressed responses)
    const transferSizes = new Map();
    let cdp = null;
    try {
      cdp = await page.createCDPSession();
      await cdp.send('Network.enable');
      const idToUrl = new Map();
      cdp.on('Network.requestWillBeSent', (e) => {
        if (idToUrl.size < 1000) idToUrl.set(e.requestId, e.request.url);
        recordConnection(e.redirectResponse);
      });
      cdp.on('Network.responseReceived', (e) => recordConnection(e.response));
      cdp.on('Network.loadingFinished', (e) => {
        const u = idToUrl.get(e.requestId);
        if (u) transferSizes.set(u, (transferSizes.get(u) || 0) + e.encodedDataLength);
      });
    } catch { cdp = null; }

    // Response metadata for every resource, plus the opening bytes of scripts (library banners)
    const responses = new Map();
    const scriptReads = [];
    page.on('response', (res) => {
      const resUrl = res.url();
      if (responses.size >= 400 || !/^https?:/i.test(resUrl)) return;
      const headers = res.headers();
      let remoteIp = null;
      try { remoteIp = res.remoteAddress()?.ip || null; } catch { /* ignore */ }
      const meta = {
        status: res.status(),
        mimeType: (headers['content-type'] || '').split(';')[0].trim() || null,
        size: Number.parseInt(headers['content-length'] || '', 10) || null,
        remoteIp,
        fromCache: (() => { try { return res.fromCache(); } catch { return false; } })()
      };
      responses.set(resUrl, meta);
      const type = (() => { try { return res.request().resourceType(); } catch { return null; } })();
      if (type === 'script' && res.status() === 200 && scriptReads.length < SCAN_LIMITS.maxScriptBodies) {
        scriptReads.push(res.buffer().then((buf) => {
          meta.size = meta.size || buf.length;
          meta.banner = new TextDecoder('utf-8').decode(buf.subarray(0, 4096));
        }).catch(() => { /* body unavailable (redirect / evicted) */ }));
      }
    });
    page.on('requestfailed', (req) => {
      const reqUrl = req.url();
      if (!/^https?:/i.test(reqUrl) || responses.has(reqUrl)) return;
      let errorText = 'failed';
      try { errorText = req.failure()?.errorText || errorText; } catch { /* ignore */ }
      responses.set(reqUrl, { status: null, failed: errorText });
    });

    let navigationWarning = null;
    let mainStatus = null;
    let mainHeaders = null;
    try {
      const mainResponse = await page.goto(url, { waitUntil: 'networkidle2', timeout: SCAN_LIMITS.screenshotTimeoutMs });
      mainStatus = mainResponse?.status() ?? null;
      mainHeaders = mainResponse?.headers() ?? null;
    } catch (error) {
      navigationWarning = error.message; // still screenshot whatever loaded
    }

    const runtimeLibraries = await page.evaluate(detectRuntimeLibraries).catch(() => ({}));
    const hiddenElements = await page.evaluate(detectHiddenElements).catch(() => []);
    const domResources = await page.evaluate(detectResourceElements).catch(() => []);
    const renderedHtml = await page.content().then((h) => h.substring(0, 1_500_000)).catch(() => null);
    const pageTitle = await page.title().catch(() => null);
    await Promise.race([Promise.allSettled(scriptReads), new Promise((r) => setTimeout(r, 4000))]);
    for (const [u, size] of transferSizes) {
      const meta = responses.get(u);
      if (meta && size) meta.size = size;
    }
    let cookies = null;
    try {
      const cookieSession = cdp || await page.createCDPSession();
      cookies = (await cookieSession.send('Network.getAllCookies')).cookies || [];
    } catch {
      cookies = await page.cookies().catch(() => null);
    }
    // The certificate chain the site actually served (base64 DER, leaf first)
    let certificates = [];
    try {
      const t = new URL(url);
      const origin = t.protocol === 'https:' ? t.origin : `https://${t.hostname}`;
      if (cdp) certificates = (await cdp.send('Network.getCertificate', { origin }))?.tableNames || [];
    } catch { /* no HTTPS connection to this origin */ }
    const image = await page.screenshot({ type: 'jpeg', quality: 60, encoding: 'base64' });

    const hosts = new Map();
    for (const r of requests) {
      const host = safeHost(r.url);
      if (!host) continue;
      hosts.set(host, (hosts.get(host) || 0) + 1);
    }
    const thirdPartyHosts = [...hosts.entries()]
      .filter(([host]) => getRegistrableDomain(host) !== targetDomain)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 40)
      .map(([host, count]) => ({ host, requests: count }));

    return {
      success: true,
      image: `data:image/jpeg;base64,${image}`,
      width: 1280,
      height: 800,
      finalUrl: page.url(),
      navigationWarning,
      requestCount: requests.length,
      thirdPartyHosts,
      runtimeLibraries,
      _requests: requests,
      _cookies: cookies,
      _hiddenElements: hiddenElements,
      _responses: responses,
      _connections: connections,
      _certificates: certificates,
      _domResources: domResources,
      _html: renderedHtml,
      _title: pageTitle,
      _mainStatus: mainStatus,
      _mainHeaders: mainHeaders
    };
  } catch (error) {
    return { success: false, error: `Screenshot failed: ${error.message}` };
  } finally {
    if (browser) {
      try { await browser.close(); } catch { /* ignore */ }
    }
  }
}

// ---------------------------------------------------------------------------
// CMS / platform detection, version and support status
// ---------------------------------------------------------------------------

/** Platforms reported in the CMS panel. Hosted platforms are patched by the vendor. */
const CMS_PLATFORMS = {
  WordPress: { type: 'Self-hosted CMS', aliases: [/^wordpress$/i] },
  Drupal: { type: 'Self-hosted CMS', aliases: [/^drupal$/i] },
  Joomla: { type: 'Self-hosted CMS', aliases: [/^joomla!?$/i] },
  Ghost: { type: 'CMS (self-hosted or Ghost(Pro))', aliases: [/^ghost$/i] },
  TYPO3: { type: 'Self-hosted CMS', aliases: [/^typo3( cms)?$/i] },
  Umbraco: { type: 'Self-hosted CMS', aliases: [/^umbraco$/i] },
  'Craft CMS': { type: 'Self-hosted CMS', aliases: [/^craft( cms)?$/i] },
  'Concrete CMS': { type: 'Self-hosted CMS', aliases: [/^concrete( cms|5)?$/i] },
  'Adobe Experience Manager': { type: 'Enterprise CMS', aliases: [/^adobe experience manager$/i] },
  Sitecore: { type: 'Enterprise CMS', aliases: [/^sitecore$/i] },
  Magento: { type: 'Self-hosted e-commerce (Adobe Commerce)', aliases: [/^magento$/i, /^adobe commerce\b/i] },
  PrestaShop: { type: 'Self-hosted e-commerce', aliases: [/^prestashop$/i] },
  OpenCart: { type: 'Self-hosted e-commerce', aliases: [/^opencart$/i] },
  WooCommerce: { type: 'WordPress e-commerce plugin', aliases: [/^woocommerce$/i] },
  Shopify: { type: 'Hosted e-commerce', hosted: true, aliases: [/^shopify$/i] },
  BigCommerce: { type: 'Hosted e-commerce', hosted: true, aliases: [/^bigcommerce$/i] },
  Squarespace: { type: 'Hosted website builder', hosted: true, aliases: [/^squarespace$/i] },
  Wix: { type: 'Hosted website builder', hosted: true, aliases: [/^wix(\.com)?( website builder)?$/i] },
  Webflow: { type: 'Hosted website builder', hosted: true, aliases: [/^webflow$/i] },
  'HubSpot CMS': { type: 'Hosted CMS', hosted: true, aliases: [/^hubspot( cms)?$/i] },
  Sitefinity: { type: 'Enterprise CMS', aliases: [/^sitefinity$/i] },
  'DNN (DotNetNuke)': { type: 'Self-hosted CMS', aliases: [/^(dnn|dotnetnuke)( platform)?$/i] },
  Kentico: { type: 'Enterprise CMS', aliases: [/^kentico( xperience)?$/i] },
  Blogger: { type: 'Hosted blog platform', hosted: true, aliases: [/^blogger$/i] },
  Weebly: { type: 'Hosted website builder', hosted: true, aliases: [/^weebly$/i] },
  'GoDaddy Website Builder': { type: 'Hosted website builder', hosted: true, aliases: [/^godaddy website builder$/i] },
  Duda: { type: 'Hosted website builder', hosted: true, aliases: [/^duda$/i] },
  Jimdo: { type: 'Hosted website builder', hosted: true, aliases: [/^jimdo$/i] },
  // Traditional & open source
  SilverStripe: { type: 'Self-hosted CMS', aliases: [/^silverstripe\b/i] },
  ExpressionEngine: { type: 'Self-hosted CMS', aliases: [/^expressionengine\b/i] },
  'Backdrop CMS': { type: 'Self-hosted CMS', aliases: [/^backdrop( cms)?\b/i] },
  // Headless & API-first (detected through the hosts that serve their content)
  Contentful: { type: 'Headless CMS (SaaS)', hosted: true, aliases: [/^contentful\b/i] },
  Sanity: { type: 'Headless CMS (SaaS)', hosted: true, aliases: [/^sanity\b/i] },
  Strapi: { type: 'Headless CMS (self-hosted or cloud)', aliases: [/^strapi\b/i] },
  'Payload CMS': { type: 'Headless CMS (self-hosted or cloud)', aliases: [/^payload( cms)?\b/i] },
  Storyblok: { type: 'Headless CMS (SaaS)', hosted: true, aliases: [/^storyblok\b/i] },
  Directus: { type: 'Headless CMS (self-hosted or cloud)', aliases: [/^directus\b/i] },
  'Kontent.ai': { type: 'Headless CMS (SaaS)', hosted: true, aliases: [/^kontent(\.ai)?\b/i] },
  Hygraph: { type: 'Headless CMS (SaaS)', hosted: true, aliases: [/^(hygraph|graphcms)\b/i] },
  Prismic: { type: 'Headless CMS (SaaS)', hosted: true, aliases: [/^prismic\b/i] },
  TinaCMS: { type: 'Headless Git-backed CMS', aliases: [/^tina( ?cms)?\b/i] },
  // Enterprise DXP & hybrid
  'Optimizely CMS': { type: 'Enterprise DXP', aliases: [/^(optimizely cms|episerver)\b/i] },
  CoreMedia: { type: 'Enterprise DXP', aliases: [/^coremedia\b/i] },
  Magnolia: { type: 'Enterprise DXP', aliases: [/^magnolia\b/i] },
  Bloomreach: { type: 'Enterprise DXP', aliases: [/^(bloomreach|hippo)\b/i] },
  Liferay: { type: 'Enterprise DXP', aliases: [/^liferay\b/i] },
  OpenText: { type: 'Enterprise CMS', aliases: [/^(opentext|teamsite|vignette)\b/i] },
  // E-commerce & headless commerce
  Saleor: { type: 'Headless commerce', aliases: [/^saleor\b/i] },
  Medusa: { type: 'Headless commerce', aliases: [/^medusa(js)?\b/i] },
  Shopware: { type: 'Self-hosted e-commerce', aliases: [/^shopware\b/i] },
  // Flat-file & Git-based
  Statamic: { type: 'Flat-file CMS', aliases: [/^statamic\b/i] },
  'Decap CMS': { type: 'Git-based CMS', aliases: [/^(decap|netlify) cms\b/i] },
  Kirby: { type: 'Flat-file CMS', aliases: [/^kirby\b/i] },
  Grav: { type: 'Flat-file CMS', aliases: [/^grav( ?cms)?\b/i] }
};

const CMS_CACHE_TTL_SECONDS = 12 * 3600;
const cmsReleaseCache = new Map(); // per isolate: key -> { at, data }

async function cachedJsonOrText(key, url, { text = false, maxBytes = 2_000_000 } = {}) {
  const hit = cmsReleaseCache.get(key);
  if (hit && Date.now() - hit.at < CMS_CACHE_TTL_SECONDS * 1000) return hit.data;
  const res = await fetchWithTimeout(url, {
    headers: { 'User-Agent': SCANNER_USER_AGENT, Accept: text ? 'application/xml,text/xml,*/*' : 'application/json' },
    cf: { cacheTtl: CMS_CACHE_TTL_SECONDS, cacheEverything: true }
  }, 8000);
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
  const { text: body } = await readBodyLimited(res, maxBytes);
  const data = text ? body : JSON.parse(body);
  cmsReleaseCache.set(key, { at: Date.now(), data });
  return data;
}

function modeOf(values) {
  const counts = new Map();
  for (const v of values) counts.set(v, (counts.get(v) || 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || null;
}

// WordPress loads bundled third-party libraries from wp-includes with *their own* version in ?ver=
const WP_BUNDLED_LIBRARY_PATHS = /\/(vendor|jquery|tinymce|imagesloaded|masonry|underscore|backbone|plupload|mediaelement|thickbox|hoverIntent|clipboard|zxcvbn|lodash|moment|react|regenerator|wp-polyfill|swfobject|colorpicker|codemirror|jcrop|twemoji)/i;

/**
 * Finds the version of a detected CMS from the strongest available signal.
 * Returns { version, source } where source describes how it was determined.
 */
async function detectCmsVersion(name, { techVersion, techEvidence, assetUrls, html, origin }) {
  const fromGenerator = techVersion && (techEvidence || []).some((e) => /generator/i.test(e)) ? { version: techVersion, source: 'meta generator / X-Generator header', disclosed: true } : null;

  if (name === 'WordPress') {
    if (fromGenerator) return fromGenerator;
    const vers = assetUrls
      .filter((u) => /\/wp-includes\//.test(u) && !WP_BUNDLED_LIBRARY_PATHS.test(u.split('?')[0].split('/wp-includes/')[1] || ''))
      .map((u) => /[?&]ver=(\d+\.\d+(?:\.\d+)?)(?:&|$)/.exec(u)?.[1])
      .filter((v) => v && /^[3-9]\./.test(v));
    const v = modeOf(vers);
    if (v) return { version: v, source: `?ver= on ${vers.length} wp-includes asset(s)`, disclosed: false };
    // One extra request: the RSS feed's <generator> line carries the core version
    if (origin) {
      try {
        const res = await fetchWithTimeout(`${origin}/feed/`, { headers: { 'User-Agent': SCANNER_USER_AGENT } }, 6000);
        if (res.ok) {
          const { text } = await readBodyLimited(res, 65_536);
          const fv = /<generator>https?:\/\/wordpress\.org\/\?v=(\d+\.\d+(?:\.\d+)?)<\/generator>/i.exec(text)?.[1];
          if (fv) return { version: fv, source: 'RSS feed <generator> (/feed/)', disclosed: true };
        } else {
          try { await res.body?.cancel(); } catch { /* ignore */ }
        }
      } catch { /* ignore */ }
    }
    return { version: null, source: null };
  }

  if (name === 'Drupal') {
    // Core libraries carry Drupal's own version; /core/assets/vendor/ holds bundled third-party libraries with theirs
    const coreVers = assetUrls
      .filter((u) => !/\/core\/assets\/vendor\//.test(u))
      .map((u) => /\/core\/(?:misc|modules|themes)\/[^?]+\?v=(\d+\.\d+\.\d+)/.exec(u)?.[1])
      .filter((v) => v && versionMajor(v) >= 8);
    const v = modeOf(coreVers);
    if (v) return { version: v, source: '?v= on Drupal core assets', disclosed: false };
    if (fromGenerator) return { ...fromGenerator, version: String(techVersion).split('.')[0] };
    const generatorMajor = /<meta[^>]+name=["']generator["'][^>]+content=["']Drupal (\d+)/i.exec(html || '')?.[1];
    if (generatorMajor) return { version: generatorMajor, source: 'meta generator (major version only)', disclosed: true };
    if (/\/misc\/drupal\.js|jQuery\.extend\(Drupal\.settings/.test(html || '') || assetUrls.some((u) => /\/misc\/drupal\.js/.test(u))) {
      return { version: '7', source: 'Drupal 7 asset layout (/misc/drupal.js)', disclosed: false };
    }
    if (assetUrls.some((u) => /\/core\/(misc|assets)\//.test(u))) return { version: '8+', source: 'Drupal 8+ asset layout (/core/)', disclosed: false };
    return { version: null, source: null };
  }

  if (name === 'Joomla') {
    if (fromGenerator) return fromGenerator;
    if (assetUrls.some((u) => /\/media\/jui\//.test(u)) || /\/media\/jui\//.test(html || '')) return { version: '3', source: 'Joomla 3 asset layout (/media/jui/)', disclosed: false };
    if (assetUrls.some((u) => /\/media\/(vendor|templates\/site)\//.test(u)) || /\/media\/(vendor|templates\/site)\//.test(html || '')) return { version: '4+', source: 'Joomla 4+ asset layout (/media/vendor/)', disclosed: false };
    return { version: null, source: null };
  }

  if (name === 'Magento') {
    if (assetUrls.some((u) => /\/static\/version\d+\//.test(u)) || /data-mage-init/.test(html || '')) return { version: '2', source: 'Magento 2 asset layout (/static/version…)', disclosed: false };
    if (assetUrls.some((u) => /\/skin\/frontend\/|\/js\/varien\//.test(u)) || /Mage\.Cookies|\/skin\/frontend\//.test(html || '')) return { version: '1', source: 'Magento 1 asset layout (/skin/frontend/)', disclosed: false };
    return { version: null, source: null };
  }

  return fromGenerator || { version: techVersion || null, source: techVersion ? 'detected with technology fingerprint' : null, disclosed: false };
}

const versionMajor = (v) => Number.parseInt(String(v || '').split('.')[0], 10);

/**
 * Support status for a CMS version.
 * status: latest | supported | outdated | insecure | end-of-life | vendor-managed | unknown
 */
async function checkCmsSupport(name, version, hosted) {
  if (hosted) return { status: 'vendor-managed', label: 'Hosted platform, patched by the vendor', source: null };
  if (!version) return { status: 'unknown', label: 'Version could not be determined', source: null };
  if (/\+$/.test(String(version))) {
    return { status: 'unknown', label: `${name} ${version.replace('+', '')} or later (exact version not exposed, so support status can't be confirmed)`, source: null };
  }

  try {
    if (name === 'WordPress') {
      const map = await cachedJsonOrText('wp-stable', 'https://api.wordpress.org/core/stable-check/1.0/');
      const latest = Object.entries(map).find(([, st]) => st === 'latest')?.[0] || null;
      const st = map[version] || map[`${version}.0`] || (/^\d+\.\d+\.0$/.test(version) ? map[version.replace(/\.0$/, '')] : undefined);
      const source = 'api.wordpress.org stable-check';
      if (st === 'latest') return { status: 'latest', label: 'Latest release', latest, source };
      if (st === 'outdated') return { status: 'outdated', label: 'Outdated but receiving security fixes; update to the latest release', latest, source };
      if (st === 'insecure') return { status: 'insecure', label: 'Insecure: WordPress has published security fixes for this version', latest, source };
      if (latest && compareVersions(version, latest) > 0) return { status: 'supported', label: `Development build, newer than the latest stable release (${latest})`, latest, source };
      return { status: 'unknown', label: `Version ${version} not found in WordPress release data`, latest, source };
    }

    if (name === 'Drupal') {
      const major = versionMajor(version);
      if (major && major <= 9) {
        const eol = { 7: 'January 2025', 8: 'November 2021', 9: 'November 2023' }[major];
        return { status: 'end-of-life', label: `Drupal ${major} reached end of life${eol ? ` in ${eol}` : ''}`, source: 'drupal.org support policy' };
      }
      const xml = await cachedJsonOrText('drupal-current', 'https://updates.drupal.org/release-history/drupal/current', { text: true, maxBytes: 32_768 });
      const branches = (/<supported_branches>([^<]+)<\/supported_branches>/.exec(xml)?.[1] || '').split(',').map((b) => b.trim()).filter(Boolean);
      const latest = /<version>(\d+\.\d+\.\d+)<\/version>/.exec(xml)?.[1] || null;
      const source = 'updates.drupal.org release history';
      if (/^\d+\.\d+\.\d+$/.test(version)) {
        const branch = branches.find((b) => version.startsWith(b));
        return branch
          ? { status: 'supported', label: `Supported branch ${branch.replace(/\.$/, '.x')}`, latest, supportedBranches: branches, source }
          : { status: 'end-of-life', label: `Branch ${version.split('.').slice(0, 2).join('.')}.x no longer receives security fixes`, latest, supportedBranches: branches, source };
      }
      if (major && branches.some((b) => b.startsWith(`${major}.`))) {
        return { status: 'supported', label: `Drupal ${major} has supported branches (exact version unknown)`, latest, supportedBranches: branches, source };
      }
      if (major) return { status: 'end-of-life', label: `Drupal ${major} has no supported branches`, latest, supportedBranches: branches, source };
      return { status: 'unknown', label: 'Exact Drupal version could not be determined', latest, supportedBranches: branches, source };
    }

    if (name === 'Joomla') {
      const major = versionMajor(version);
      const data = await cachedJsonOrText('joomla-latest', 'https://downloads.joomla.org/api/v1/latest/cms');
      const branches = (data.branches || []).map((b) => ({ major: Number.parseInt(/(\d+)/.exec(b.branch)?.[1] || '0', 10), version: b.version })).filter((b) => b.major);
      const majors = [...new Set(branches.map((b) => b.major))].sort((a, b) => b - a);
      const supportedMajors = majors.slice(0, 2); // Joomla supports the current and the previous major
      const latest = branches.find((b) => b.major === majors[0])?.version || null;
      const source = 'downloads.joomla.org';
      if (!major) return { status: 'unknown', label: `Joomla ${version} (exact version unknown)`, latest, source };
      if (!supportedMajors.includes(major)) return { status: 'end-of-life', label: `Joomla ${major} is end-of-life`, latest, source };
      const branchLatest = branches.find((b) => b.major === major)?.version;
      if (/^\d+\.\d+\.\d+$/.test(version) && branchLatest && compareVersions(version, branchLatest) < 0) {
        return { status: 'outdated', label: `Behind the latest ${major}.x release (${branchLatest})`, latest, source };
      }
      return { status: 'supported', label: `Joomla ${major} is supported`, latest, source };
    }

    if (name === 'Magento' && versionMajor(version) === 1) {
      return { status: 'end-of-life', label: 'Magento 1 reached end of life in June 2020', source: 'Adobe support policy' };
    }
    if (name === 'Ghost' && versionMajor(version) && versionMajor(version) < 5) {
      return { status: 'end-of-life', label: `Ghost ${versionMajor(version)} is no longer supported`, source: 'Ghost support policy' };
    }
  } catch (error) {
    return { status: 'unknown', label: `Release data unavailable: ${error.message}`, source: null };
  }
  return { status: 'unknown', label: 'No public support data for this platform', source: null };
}

/**
 * Keyword fallback: strong phrases and markers platforms leave in their own HTML (credit lines,
 * signature comments, characteristic class names / URL shapes). Bare product names are deliberately
 * not matched, so an article that merely mentions "WordPress" does not count.
 * A capture group, where present, picks up a version from the same phrase.
 */
const POWERED_BY = String.raw`(?:proudly\s+)?(?:powered|built|made|created)\s+(?:by|with|on|using)\s*(?:<[^>]{0,200}>\s*)*`;
const VERSION_AFTER = String.raw`(?:\s*(?:<[^>]{0,200}>\s*)*v?(\d+(?:\.\d+){0,2})\b)?`;
const kw = (src, flags = 'i') => new RegExp(src, flags);
const CMS_KEYWORDS = [
  ['WordPress', kw(`${POWERED_BY}wordpress${VERSION_AFTER}`), 'credit line'],
  ['WordPress', /class=["'][^"']*\bwp-block-[a-z]/i, 'wp-block- classes'],
  ['WordPress', /wpemojiSettings|wp-emoji-release/i, 'WordPress emoji script'],
  ['WordPress', /\/xmlrpc\.php\?rsd/i, 'xmlrpc.php RSD link'],
  ['WordPress', /<!--[^>]{0,80}Yoast SEO plugin/i, 'Yoast SEO comment'],
  ['Drupal', kw(`${POWERED_BY}drupal${VERSION_AFTER}`), 'credit line'],
  ['Drupal', /data-drupal-selector|drupal-settings-json/i, 'Drupal settings markup'],
  ['Joomla', kw(`${POWERED_BY}joomla!?${VERSION_AFTER}`), 'credit line'],
  ['Joomla', /index\.php\?option=com_[a-z]+/i, 'index.php?option=com_ URLs'],
  ['TYPO3', /This website is powered by TYPO3/i, 'TYPO3 signature comment'],
  ['Squarespace', /<!--\s*This is Squarespace\.\s*-->/i, 'Squarespace signature comment'],
  ['Squarespace', kw(`${POWERED_BY}squarespace`), 'credit line'],
  ['Webflow', /This site was created in Webflow/i, 'Webflow signature comment'],
  ['Wix', kw(`${POWERED_BY}wix(?:\\.com)?\\b`), 'credit line'],
  ['Shopify', kw(`${POWERED_BY}shopify`), 'credit line'],
  ['Shopify', /Shopify\.shop\s*=/i, 'Shopify.shop script'],
  ['Ghost', kw(`${POWERED_BY}ghost\\b${VERSION_AFTER}`), 'credit line'],
  ['Magento', /mage\/cookies|Magento_[A-Z][a-zA-Z]+\//, 'Magento module paths'],
  ['PrestaShop', kw(`${POWERED_BY}prestashop`), 'credit line'],
  ['PrestaShop', /var prestashop\s*=/i, 'prestashop JS object'],
  ['OpenCart', kw(`${POWERED_BY}opencart`), 'credit line'],
  ['OpenCart', /index\.php\?route=(?:product|common|checkout|information)\//i, 'index.php?route= URLs'],
  ['Umbraco', kw(`${POWERED_BY}umbraco`), 'credit line'],
  ['Craft CMS', kw(`${POWERED_BY}craft\\s*cms`), 'credit line'],
  ['Concrete CMS', kw(`${POWERED_BY}concrete(?:\\s*cms|5)`), 'credit line'],
  ['Sitefinity', /Telerik\.Sitefinity|data-sf-element|sf_pagesitemap/i, 'Sitefinity markup'],
  ['DNN (DotNetNuke)', /\/DesktopModules\/|dnn_ContentPane|DNN Platform/i, 'DNN markup'],
  ['Kentico', /\bkentico\b|\/CMSPages\/|CMSPreferredCulture|\/kentico\//i, 'Kentico markup'],
  ['Blogger', /blogger\.com\/static|<b:skin|blogblog\.com/i, 'Blogger assets'],
  ['Weebly', /editmysite\.com|_W\.configDomain/i, 'Weebly assets'],
  ['GoDaddy Website Builder', /img1\.wsimg\.com|GoDaddy Website Builder/i, 'GoDaddy assets'],
  ['Duda', /irp\.cdn-website\.com|dmAlbum|dudaone/i, 'Duda assets'],
  ['Jimdo', /jimdo(?:cdn)?\.com/i, 'Jimdo assets'],
  // Traditional & open source
  ['SilverStripe', /\/_?resources\/(?:vendor\/)?silverstripe\/|silverstripe-/i, 'SilverStripe resource paths'],
  ['ExpressionEngine', /\/themes\/ee\/|name=["']ACT["']|exp_csrf_token/i, 'ExpressionEngine markup'],
  ['Backdrop CMS', /\/core\/misc\/backdrop\.js|Backdrop\.settings/i, 'Backdrop core script'],
  // Headless & API-first
  ['Contentful', /\b(?:images|assets|videos|downloads)\.ctfassets\.net\//i, 'Contentful asset host (ctfassets.net)'],
  ['Sanity', /\bcdn\.sanity\.io\/(?:images|files)\//i, 'Sanity asset host (cdn.sanity.io)'],
  ['Strapi', /\.strapiapp\.com|x-powered-by:\s*strapi/i, 'Strapi host / header'],
  ['Payload CMS', /\/api\/media\/file\/|x-powered-by:\s*payload/i, 'Payload media route / header'],
  ['Storyblok', /\ba(?:-[a-z]{2})?\.storyblok\.com\/f\/|app\.storyblok\.com|storyblok-v2-latest\.js/i, 'Storyblok asset host'],
  ['Directus', /\.directus\.(?:app|cloud)\b|\/directus\/assets\//i, 'Directus host / asset path'],
  ['Kontent.ai', /\b(?:preview-)?assets-[a-z]{2}-\d{2}\.kc-usercontent\.com/i, 'Kontent.ai asset host'],
  ['Hygraph', /\bmedia\.graphassets\.com|\.hygraph\.com|\.graphcms\.com/i, 'Hygraph asset host'],
  ['Prismic', /\b(?:images|[a-z0-9-]+\.cdn)\.prismic\.io|static\.cdn\.prismic\.io/i, 'Prismic asset host'],
  ['TinaCMS', /\bassets\.tina\.io|content\.tinajs\.io|data-tina-field/i, 'TinaCMS assets / fields'],
  // Enterprise DXP & hybrid
  ['Optimizely CMS', /\/(?:globalassets|contentassets)\/|EPiServer|epi-editmode/i, 'Optimizely (Episerver) content paths'],
  ['CoreMedia', /\/resource\/blob\/\d+\/|data-cm-metadata|coremedia\.(?:min\.)?js/i, 'CoreMedia blob paths / metadata'],
  ['Magnolia', /\/dam\/jcr:|\/\.resources\/[a-z0-9-]+\/|mgnl-/i, 'Magnolia DAM / resource paths'],
  ['Bloomreach', /\/binaries\/content\/(?:gallery|assets)\/|_cmsinternal|hippo-/i, 'Bloomreach (Hippo) binaries paths'],
  ['Liferay', /Liferay\.(?:ThemeDisplay|authToken|Portlet)|\/o\/frontend-js-|\/combo\?browserId=|liferay-portal:/i, 'Liferay markup / header'],
  ['OpenText', /vgnextoid|vgnextchannel|vgn-ext-templating|\/iw-mount\//i, 'OpenText (Vignette / TeamSite) URLs'],
  // E-commerce & headless commerce
  ['Saleor', /\.saleor\.cloud|saleor-storefront/i, 'Saleor Cloud API'],
  ['Medusa', /\.medusajs\.app|@medusajs\/|x-publishable-api-key/i, 'Medusa backend'],
  ['Shopware', /\/bundles\/storefront\/|window\.router\[['"]frontend\.|shopware\.php|sw-csrf/i, 'Shopware storefront'],
  // Flat-file & Git-based
  ['Statamic', /\/vendor\/statamic\/|data-statamic/i, 'Statamic vendor assets'],
  ['Decap CMS', /decap-cms|netlify-cms|identity\.netlify\.com\/v1\/netlify-identity-widget\.js/i, 'Decap / Netlify CMS script'],
  ['Kirby', /\/media\/pages\/[^"'\s]+\/[0-9a-f]{10,}-\d+\//i, 'Kirby media paths'],
  ['Grav', /\/user\/(?:themes|plugins)\/[a-z0-9_-]+\//i, 'Grav user theme / plugin paths']
];

/** Credit-line and generator-tag names for the simple keyword search (one pattern pair per platform). */
const CMS_CREDIT_NAMES = {
  SilverStripe: 'silver\\s?stripe', ExpressionEngine: 'expression\\s?engine', 'Backdrop CMS': 'backdrop\\s*cms',
  Contentful: 'contentful', Sanity: 'sanity(?:\\.io)?', Strapi: 'strapi', 'Payload CMS': 'payload\\s*cms', Storyblok: 'storyblok',
  Directus: 'directus', 'Kontent.ai': 'kontent\\.ai', Hygraph: 'hygraph', Prismic: 'prismic', TinaCMS: 'tina\\s*cms',
  'Optimizely CMS': '(?:optimizely\\s*cms|episerver)', CoreMedia: 'coremedia', Magnolia: 'magnolia(?:\\s*cms)?', Bloomreach: 'bloomreach',
  Liferay: 'liferay', OpenText: 'opentext', Saleor: 'saleor', Medusa: 'medusa(?:js)?', Shopware: 'shopware', Statamic: 'statamic',
  'Decap CMS': 'decap\\s*cms', Kirby: 'kirby(?:\\s*cms)?', Grav: 'grav(?:\\s*cms)?', 'Craft CMS': 'craft\\s*cms', 'Concrete CMS': 'concrete\\s*(?:cms|5)',
  Ghost: 'ghost', TYPO3: 'typo3', 'Adobe Experience Manager': 'adobe\\s*experience\\s*manager', Sitecore: 'sitecore', Kentico: 'kentico',
  BigCommerce: 'bigcommerce', WooCommerce: 'woocommerce', PrestaShop: 'prestashop', Magento: '(?:magento|adobe\\s*commerce)'
};
for (const [name, nameRe] of Object.entries(CMS_CREDIT_NAMES)) {
  if (!CMS_KEYWORDS.some(([n, , label]) => n === name && label === 'credit line')) {
    CMS_KEYWORDS.push([name, kw(`${POWERED_BY}${nameRe}\\b${VERSION_AFTER}`), 'credit line']);
  }
  CMS_KEYWORDS.push([name, kw(`<meta[^>]+name=["']generator["'][^>]+content=["']\\s*${nameRe}\\b(?:\\s*(?:cms|platform|commerce))?${VERSION_AFTER}`), 'meta generator']);
}

/**
 * Regions where genuine platform credits appear: <footer> blocks, elements whose id/class mentions
 * footer/credit/copyright/site-info/powered, HTML comments and the last part of the document.
 * Credit-line phrases are only matched here, so article text ("our site was built with WordPress")
 * does not trigger a detection.
 */
function creditRegions(html) {
  if (!html) return '';
  const parts = [];
  for (const m of html.matchAll(/<footer\b[\s\S]{0,20000}?<\/footer>/gi)) parts.push(m[0]);
  for (const m of html.matchAll(/<[a-z]+\b[^>]*\b(?:id|class)=["'][^"']*(?:footer|credit|copyright|site-info|powered|colophon)[^"']*["'][^>]*>[\s\S]{0,1500}/gi)) parts.push(m[0]);
  for (const m of html.matchAll(/<!--[\s\S]{0,500}?-->/g)) parts.push(m[0]);
  parts.push(html.substring(Math.floor(html.length * 0.85)));
  return parts.join('\n');
}

function keywordMatches(texts, extraTexts = []) {
  const hits = new Map(); // platform -> { evidence: [], version }
  const scoped = texts.map(creditRegions);
  texts = [...texts, ...extraTexts]; // request URLs and response headers: markers only, never credit lines
  for (const [name, re, label] of CMS_KEYWORDS) {
    const pool = label === 'credit line' ? scoped : texts;
    for (const text of pool) {
      if (!text) continue;
      const m = re.exec(text);
      if (!m) continue;
      const hit = hits.get(name) || { evidence: [], version: null };
      // Plain-text evidence: keep comment text (credit lines live there), drop markup and any stray angle brackets
      const snippet = stripTags(m[0].replace(/^<meta[^>]*content=["']/i, '').replace(/<!--|--!?>/g, ' ')).replace(/[<>]/g, ' ').replace(/\s+/g, ' ').trim().substring(0, 80);
      if (!hit.evidence.some((e) => e.startsWith(label))) hit.evidence.push(`${label}: "${snippet}"`);
      if (!hit.version && m[1]) hit.version = m[1];
      hits.set(name, hit);
      break;
    }
  }
  return hits;
}

async function analyzeCms({ technologies, html, renderedHtml, renderedRequests, finalUrl, headers }) {
  const assetUrls = [
    ...(html ? extractAssetUrls(html) : []),
    ...((renderedRequests || []).map((r) => r.url))
  ];
  let origin = null;
  try { origin = new URL(finalUrl).origin; } catch { /* ignore */ }

  const found = [];
  for (const t of technologies) {
    const entry = Object.entries(CMS_PLATFORMS).find(([, meta]) => meta.aliases.some((re) => re.test(t.name)));
    if (!entry || found.some((f) => f.name === entry[0])) continue;
    const [name, meta] = entry;
    const { version, source, disclosed } = await detectCmsVersion(name, { techVersion: t.version, techEvidence: t.evidence, assetUrls, html, origin });
    const support = await checkCmsSupport(name, version, !!meta.hosted);
    found.push({ name, type: meta.type, hosted: !!meta.hosted, version, versionSource: source, versionDisclosed: !!disclosed, evidence: t.evidence || [], detectedVia: t.sources || [], support });
    if (version && !t.version) t.version = version; // keep the technologies table consistent
  }

  for (const f of found) f.confidence = 'high';

  // Keyword fallback over the fetched and rendered HTML
  const requestText = (renderedRequests || []).map((r) => r.url).join('\n');
  const headerText = headers ? [...headers].map(([k, v]) => `${k}: ${v}`).join('\n') : '';
  const keywordHits = keywordMatches([html, renderedHtml], [requestText, headerText]);
  for (const [name, hit] of keywordHits) {
    const existing = found.find((f) => f.name === name);
    if (existing) {
      // Already fingerprinted: a version found in a credit line can still fill a gap
      if (!existing.version && hit.version) {
        existing.version = hit.version;
        existing.versionSource = 'version in credit line';
        existing.versionDisclosed = true;
        existing.support = await checkCmsSupport(name, hit.version, existing.hosted);
      }
      existing.evidence = [...existing.evidence, ...hit.evidence].slice(0, 6);
      continue;
    }
    const meta = CMS_PLATFORMS[name];
    const detected = await detectCmsVersion(name, { techVersion: hit.version, techEvidence: [], assetUrls, html, origin });
    const { version, disclosed } = detected;
    let source = detected.source;
    if (source === 'detected with technology fingerprint' && hit.version) {
      source = hit.evidence.some((e) => e.startsWith('meta generator')) ? 'meta generator' : 'version in credit line';
    }
    const finalVersion = version || hit.version || null;
    found.push({
      name,
      type: meta.type,
      hosted: !!meta.hosted,
      version: finalVersion,
      versionSource: source || (hit.version ? 'version in credit line' : null),
      versionDisclosed: !!disclosed || !!hit.version,
      evidence: hit.evidence,
      detectedVia: ['keyword'],
      confidence: hit.evidence.length >= 2 ? 'medium' : 'low',
      support: await checkCmsSupport(name, finalVersion, !!meta.hosted)
    });
    // Surface keyword-only platforms in the technologies table too
    if (!technologies.some((t) => t.name === name)) {
      technologies.push({ name, category: meta.hosted ? 'Website builder' : 'CMS', version: finalVersion, sources: ['keyword'], evidence: hit.evidence.slice(0, 3), vulnerabilities: [] });
    }
  }

  // WooCommerce runs on WordPress; list the CMS first, then by confidence
  const confRank = { high: 0, medium: 1, low: 2 };
  found.sort((a, b) => (confRank[a.confidence] - confRank[b.confidence]) || 0);
  found.sort((a, b) => (a.type.includes('plugin') ? 1 : 0) - (b.type.includes('plugin') ? 1 : 0));
  return { detected: found.length > 0, primary: found[0]?.name || null, platforms: found };
}

// ---------------------------------------------------------------------------
// Off-domain resources (scripts, styles, images, fonts, frames, API calls)
// ---------------------------------------------------------------------------

/** Known third-party domains -> category / vendor. Falls back to the cookie vendor table. */
const RESOURCE_DOMAIN_VENDORS = [
  [/(^|\.)(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|code\.jquery\.com|ajax\.aspnetcdn\.com|stackpath\.bootstrapcdn\.com|maxcdn\.bootstrapcdn\.com|cdn\.skypack\.dev|esm\.sh)$/, 'Public CDN', null],
  [/(^|\.)(fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|p\.typekit\.net|use\.fontawesome\.com|kit\.fontawesome\.com|fonts\.bunny\.net)$/, 'Fonts', null],
  [/(^|\.)(googletagmanager\.com|tags\.tiqcdn\.com|assets\.adobedtm\.com|cdn\.segment\.com|tealium\w*\.com)$/, 'Tag manager', null],
  [/(^|\.)(google-analytics\.com|analytics\.google\.com|static\.cloudflareinsights\.com|cloudflareinsights\.com|plausible\.io|matomo\.cloud|clarity\.ms|static\.hotjar\.com|script\.hotjar\.com|cdn\.mxpnl\.com|api\.amplitude\.com|cdn\.amplitude\.com|heapanalytics\.com|fullstory\.com|newrelic\.com|nr-data\.net|js-agent\.newrelic\.com|sentry\.io|sentry-cdn\.com|browser-intake-datadoghq\.com|datadoghq-browser-agent\.com)$/, 'Analytics / monitoring', null],
  [/(^|\.)(connect\.facebook\.net|platform\.twitter\.com|platform\.linkedin\.com|snap\.licdn\.com|static\.addtoany\.com|s7\.addthis\.com|apis\.google\.com)$/, 'Social', null],
  [/(^|\.)(youtube\.com|youtube-nocookie\.com|ytimg\.com|googlevideo\.com|vimeo\.com|vimeocdn\.com|jwplayer\.com|jwpcdn\.com|brightcove\.(com|net)|wistia\.(com|net))$/, 'Video', null],
  [/(^|\.)(js\.stripe\.com|m\.stripe\.network|stripe\.com|paypal\.com|paypalobjects\.com|braintreegateway\.com|checkout\.com|adyen\.com|square(up)?\.com|afterpay\.com|klarna\.com)$/, 'Payments', null],
  [/(^|\.)(recaptcha\.net|www\.gstatic\.com|hcaptcha\.com|challenges\.cloudflare\.com)$/, 'Security / CAPTCHA', null],
  [/(^|\.)(privacy-mgmt\.com|sourcepoint\.com|cmp\.inmobi\.com|quantcast\.mgr\.consensu\.org|termly\.io|osano\.com)$/, 'Consent manager', null],
  [/(^|\.)(usefathom\.com|plausible\.io|simpleanalytics\w*\.com|goatcounter\.com|chartbeat\.(com|net)|parsely\.com|scorecardresearch\.com|imrworldwide\.com|dotmetrics\.net|omtrdc\.net|demdex\.net|2o7\.net|sc-static\.net)$/, 'Analytics / monitoring', null],
  [/(^|\.)(carbonads\.(com|net)|buysellads\.(com|net)|the-ozone-project\.com|googlesyndication\.com|doubleclick\.net|adnxs\.com|amazon-adsystem\.com|criteo\.(com|net)|taboola\.com|outbrain\.com|pubmatic\.com|rubiconproject\.com|openx\.net|casalemedia\.com|adsrvr\.org|teads\.tv|moatads\.com|prebid\.org|cxense\.com|permutive\.(app|com)|doubleverify\.com|webcontentassessor\.com|adsafeprotected\.com|id5-sync\.com)$/, 'Advertising', null],
  [/(^|\.)(cookielaw\.org|onetrust\.com|cookiebot\.com|consensu\.org|didomi\.io|usercentrics\.eu|trustarc\.com|cookieyes\.com|iubenda\.com)$/, 'Consent manager', null],
  [/(^|\.)(intercom\.io|intercomcdn\.com|zendesk\.com|zdassets\.com|livechatinc\.com|tawk\.to|drift\.com|crisp\.chat|hubspot\.com|hs-scripts\.com|hs-analytics\.net|hsforms\.net)$/, 'Chat / CRM', null],
  [/(^|\.)(cloudfront\.net|akamaized\.net|akamaihd\.net|fastly\.net|azureedge\.net|azurefd\.net|b-cdn\.net|kxcdn\.com|cdn77\.org|edgekey\.net|amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|r2\.dev|wp\.com|shopifycdn\.com|cdn\.shopify\.com|squarespace-cdn\.com|wixstatic\.com|website-files\.com)$/, 'Hosting / CDN', null],
  [/(^|\.)(maps\.googleapis\.com|maps\.gstatic\.com|api\.mapbox\.com|tile\.openstreetmap\.org)$/, 'Maps', null]
];

const SCRIPT_BANNERS = [
  [/jQuery UI - v(\d+\.\d+\.\d+)/i, 'jQuery UI'],
  [/jQuery Migrate - v(\d+\.\d+\.\d+)/i, 'jQuery Migrate'],
  [/jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/i, 'jQuery'],
  [/Bootstrap v(\d+\.\d+\.\d+)/i, 'Bootstrap'],
  [/AngularJS v(\d+\.\d+\.\d+)/i, 'AngularJS'],
  [/Vue\.js v(\d+\.\d+\.\d+)/i, 'Vue'],
  [/moment\.js[\s\S]{0,40}?version\s*:\s*(\d+\.\d+\.\d+)/i, 'Moment.js'],
  [/handlebars v(\d+\.\d+\.\d+)/i, 'Handlebars'],
  [/DOMPurify (\d+\.\d+\.\d+)/i, 'DOMPurify'],
  [/Underscore\.js (\d+\.\d+\.\d+)/i, 'Underscore'],
  [/@popperjs\/core v(\d+\.\d+\.\d+)|Popper\.js v(\d+\.\d+\.\d+)/i, 'Popper'],
  [/Swiper (\d+\.\d+\.\d+)/i, 'Swiper'],
  [/GSAP (\d+\.\d+\.\d+)/i, 'GSAP'],
  [/Chart\.js v(\d+\.\d+\.\d+)/i, 'Chart.js'],
  [/D3 v?(\d+\.\d+\.\d+)|d3js\.org v(\d+\.\d+\.\d+)/i, 'D3'],
  [/Modernizr (\d+\.\d+\.\d+)/i, 'Modernizr'],
  [/axios v(\d+\.\d+\.\d+)/i, 'Axios'],
  [/Lodash <https:\/\/lodash\.com\/>[\s\S]{0,300}?(\d+\.\d+\.\d+)|lodash v?(\d+\.\d+\.\d+)/i, 'Lodash']
];

function identifyScriptBanner(text) {
  if (!text) return null;
  for (const [re, name] of SCRIPT_BANNERS) {
    const m = re.exec(text);
    if (m) {
      const version = m.slice(1).find(Boolean);
      return { name, version };
    }
  }
  return null;
}

function classifyResourceDomain(host) {
  const hit = RESOURCE_DOMAIN_VENDORS.find(([re]) => re.test(host));
  if (hit) return { category: hit[1], vendor: hit[2] };
  const vendor = COOKIE_DOMAIN_VENDORS.find(([re]) => re.test(host));
  if (vendor) return { category: vendor[1] === 'Marketing' ? 'Advertising' : vendor[1] === 'Analytics' ? 'Analytics / monitoring' : vendor[1], vendor: vendor[2] };
  return { category: 'Unclassified', vendor: null };
}

const RESOURCE_TYPE_LABELS = { script: 'script', stylesheet: 'style', image: 'image', font: 'font', media: 'media', xhr: 'xhr', fetch: 'fetch', document: 'frame', websocket: 'websocket', manifest: 'manifest', eventsource: 'eventsource', ping: 'beacon', other: 'other' };

/**
 * Inventory of everything the rendered page fetched from other domains, grouped by domain,
 * with the third-party scripts listed individually (SRI, transport, size, library banner).
 * Falls back to the static HTML asset list when the page could not be rendered.
 */
/**
 * Heuristic for domains that belong to the scanned site's owner (e.g. bbci.co.uk for bbc.co.uk,
 * githubassets.com for github.com): the domain is listed in the site's own TLS certificate, or its
 * name starts with the site's brand label.
 */
function makeRelatedDomainTest(targetDomain, certificateNames) {
  const brand = (targetDomain || '').split('.')[0];
  const certDomains = new Set((certificateNames || []).map((n) => getRegistrableDomain(n.replace(/^\*\./, ''))).filter(Boolean));
  return (domain) => {
    if (certDomains.has(domain)) return 'listed in the site certificate';
    const label = domain.split('.')[0];
    if (brand.length >= 3 && label !== brand && label.startsWith(brand)) return `name matches "${brand}"`;
    return null;
  };
}

function analyzeOffDomain({ requests, responses, domResources, html, pageUrl, targetDomain, browserInspected, certificateNames }) {
  const pageIsHttps = (pageUrl || '').startsWith('https:');
  const isOffDomain = (host) => (getRegistrableDomain(host) || host) !== targetDomain;
  const relatedReason = makeRelatedDomainTest(targetDomain, certificateNames);
  const domMeta = new Map((domResources || []).map((d) => [d.url, d]));

  let entries = [];
  if (browserInspected) {
    entries = (requests || [])
      .filter((r) => !(r.navigation && r.mainFrame))
      .map((r) => ({ url: r.url, type: r.type, frame: r.mainFrame ? 'main' : 'sub-frame', response: responses?.get(r.url) || null }));
  } else if (html) {
    // Static fallback: resources referenced in the HTML (not executed)
    const re = /<(script|link|img|iframe|source|video|audio)\b[^>]*?\b(src|href)\s*=\s*["']([^"']+)["'][^>]*>/gi;
    let m;
    while ((m = re.exec(html)) !== null && entries.length < 400) {
      const tag = m[1].toLowerCase();
      if (tag === 'link' && !/rel\s*=\s*["'][^"']*(stylesheet|preload|icon)/i.test(m[0])) continue;
      let abs;
      try { abs = new URL(m[3], pageUrl).href; } catch { continue; }
      if (!/^https?:/i.test(abs)) continue;
      const type = tag === 'script' ? 'script' : tag === 'link' ? 'stylesheet' : tag === 'iframe' ? 'document' : tag === 'img' ? 'image' : 'media';
      entries.push({ url: abs, type, frame: 'main', response: null, staticIntegrity: /\bintegrity\s*=/i.test(m[0]) });
    }
  }

  const domains = new Map();
  const scripts = [];
  let totalOffDomain = 0;
  let insecure = 0;
  let failed = 0;
  let totalRequests = 0;
  let totalScripts = 0;

  for (const e of entries) {
    const host = safeHost(e.url);
    if (!host) continue;
    totalRequests++;
    if (!isOffDomain(host)) continue;
    totalOffDomain++;
    const domain = getRegistrableDomain(host) || host;
    const typeLabel = RESOURCE_TYPE_LABELS[e.type] || e.type || 'other';
    const isHttp = e.url.startsWith('http:');
    const isFailed = !!e.response?.failed || (e.response?.status ?? 0) >= 400;
    if (isHttp && pageIsHttps) insecure++;
    if (isFailed) failed++;

    let d = domains.get(domain);
    if (!d) {
      const related = relatedReason(domain);
      const { category, vendor } = related ? { category: 'Site-owned (related domain)', vendor: null } : classifyResourceDomain(host);
      d = { domain, category, vendor, related: !!related, relatedReason: related, hosts: new Set(), ips: new Set(), requests: 0, types: {}, bytes: 0, insecure: 0, failed: 0, ipLiteral: isIpLiteral(host) };
      domains.set(domain, d);
    }
    d.hosts.add(host);
    if (e.response?.remoteIp && d.ips.size < 3) d.ips.add(e.response.remoteIp);
    d.requests++;
    d.types[typeLabel] = (d.types[typeLabel] || 0) + 1;
    d.bytes += e.response?.size || 0;
    if (isHttp && pageIsHttps) d.insecure++;
    if (isFailed) d.failed++;

    if (e.type === 'script') totalScripts++;
    if (e.type === 'script' && scripts.length < SCAN_LIMITS.maxOffDomainScripts && !scripts.some((x) => x.url === shortUrl(e.url, 200))) {
      const dom = domMeta.get(e.url);
      const banner = identifyScriptBanner(e.response?.banner);
      scripts.push({
        url: shortUrl(e.url, 200),
        domain,
        host,
        category: d.category,
        vendor: d.vendor,
        related: d.related,
        integrity: dom ? dom.integrity : (e.staticIntegrity ?? null),
        injected: browserInspected ? !dom : false,
        insecure: isHttp,
        status: e.response?.status ?? null,
        failed: e.response?.failed || null,
        size: e.response?.size ?? null,
        frame: e.frame,
        library: banner ? `${banner.name}${banner.version ? ` ${banner.version}` : ''}` : null,
        _banner: banner
      });
    }
  }

  const domainList = [...domains.values()]
    .map((d) => ({ ...d, hosts: [...d.hosts].slice(0, 6), ips: [...d.ips], scriptCount: d.types.script || 0 }))
    .sort((a, b) => (Number(a.related) - Number(b.related)) || (b.scriptCount - a.scriptCount) || (b.requests - a.requests));

  // Site-owned related domains are listed but excluded from third-party counts
  const scriptDomains = domainList.filter((d) => d.scriptCount > 0 && !d.related);
  const scriptsWithoutSri = scripts.filter((sc) => sc.integrity === false && !sc.related && sc.category !== 'Tag manager');
  scripts.sort((a, b) => (Number(a.related) - Number(b.related)) || (Number(b.integrity === false) - Number(a.integrity === false)));

  return {
    browserInspected,
    source: browserInspected ? 'rendered page (all network requests)' : 'static HTML only (page could not be rendered)',
    totalRequests,
    offDomainRequests: totalOffDomain,
    domainCount: domainList.filter((d) => !d.related).length,
    relatedDomains: domainList.filter((d) => d.related).map((d) => ({ domain: d.domain, reason: d.relatedReason })),
    scriptDomainCount: scriptDomains.length,
    scriptCount: totalScripts,
    thirdPartyScriptCount: domainList.filter((d) => !d.related).reduce((n, d) => n + d.scriptCount, 0),
    scriptsWithoutSri: scriptsWithoutSri.length,
    insecureRequests: insecure,
    failedRequests: failed,
    byCategory: domainList.filter((d) => !d.related).reduce((acc, d) => { acc[d.category] = (acc[d.category] || 0) + 1; return acc; }, {}),
    domains: domainList.slice(0, SCAN_LIMITS.maxOffDomainDomains),
    truncatedDomains: domainList.length > SCAN_LIMITS.maxOffDomainDomains,
    scripts
  };
}

// ---------------------------------------------------------------------------
// Affiliate activity / cookie stuffing
// ---------------------------------------------------------------------------

/**
 * Affiliate network endpoints. `click` patterns identify click/redirect URLs (the ones that set
 * affiliate cookies); `impression` patterns identify legitimate impression pixels.
 * `merchants` are registrable domains that belong to the network/merchant itself (scanning those is not stuffing).
 */
const AFFILIATE_NETWORKS = [
  { name: 'Amazon Associates', host: /(^|\.)amazon\.[a-z.]{2,6}$/, click: /[?&]tag=[^&]+/, idParam: 'tag', merchants: /^amazon\./ },
  { name: 'Amazon Associates', host: /(^|\.)amzn\.(to|eu|asia)$/, click: /^\/./, merchants: /^amazon\./ },
  { name: 'Awin', host: /(^|\.)awin1\.com$/, click: /\/(cread|awclick)\.php/i, idParam: 'awinaffid', merchants: /^awin\.com$/ },
  { name: 'CJ Affiliate', host: /(^|\.)(anrdoezrs\.net|jdoqocy\.com|tkqlhce\.com|dpbolvw\.net|kqzyfj\.com|qksrv\.net|tqlkg\.com|lduhtrp\.net|ftjcfx\.com|awltovhc\.com|yceml\.net)$/, click: /\/(click-|links\/|[a-z]{2,6}\d*-)/i, impression: /\/image-/i, merchants: /^cj\.com$/ },
  { name: 'Impact', host: /(^|\.)(sjv\.io|pxf\.io|evyy\.net|ojrq\.net|7eer\.net|r4lb\.net|vzew\.net)$/, click: /^\/(c|[a-z0-9]{2,})\//i, merchants: /^impact\.com$/ },
  { name: 'Rakuten Advertising', host: /(^|\.)linksynergy\.com$/, click: /\/(deeplink|fs-bin\/click|link)/i, impression: /\/fs-bin\/show/i, idParam: 'id', merchants: /^rakutenadvertising\.com$/ },
  { name: 'ShareASale', host: /(^|\.)shareasale\.com$/, click: /\/(r|m-pr)\.cfm/i, idParam: 'u', merchants: /^shareasale\.com$/ },
  { name: 'ClickBank', host: /(^|\.)hop\.clickbank\.net$/, click: /./, merchants: /^clickbank\.(com|net)$/ },
  { name: 'Partnerize', host: /(^|\.)prf\.hn$/, click: /\/click\//i, merchants: /^partnerize\.com$/ },
  { name: 'eBay Partner Network', host: /(^|\.)rover\.ebay\.[a-z.]+$/, click: /./, merchants: /^ebay\./ },
  { name: 'eBay Partner Network', host: /(^|\.)ebay\.[a-z.]{2,6}$/, click: /[?&]campid=\d+/i, idParam: 'campid', merchants: /^ebay\./ },
  { name: 'Skimlinks', host: /(^|\.)go\.skimresources\.com$/, click: /./, idParam: 'id', merchants: /^skimlinks\.com$/ },
  { name: 'Sovrn Commerce (VigLink)', host: /(^|\.)redirect\.viglink\.com$/, click: /./, idParam: 'key', merchants: /^(sovrn|viglink)\.com$/ },
  { name: 'Tradedoubler', host: /(^|\.)clk\.tradedoubler\.com$/, click: /./, impression: /\/(imp|impression)/i, merchants: /^tradedoubler\.com$/ },
  { name: 'Ascend (Pepperjam)', host: /(^|\.)(pjtra\.com|pntra\.com|gopjn\.com|pjatr\.com|pntrs\.com|pntrac\.com)$/, click: /\/t\//i, merchants: /^(pepperjam|ascendpartner)\.com$/ },
  { name: 'Webgains', host: /(^|\.)track\.webgains\.com$/, click: /\/click\.html/i, merchants: /^webgains\.com$/ },
  { name: 'AvantLink', host: /(^|\.)avantlink\.com$/, click: /\/click\.php/i, merchants: /^avantlink\.com$/ },
  { name: 'FlexOffers', host: /(^|\.)track\.flexlinkspro\.com$/, click: /./, merchants: /^flexoffers\.com$/ },
  { name: 'Admitad', host: /(^|\.)(ad\.admitad\.com|alitems\.com|lenkmio\.com)$/, click: /\/g\//i, merchants: /^admitad\.com$/ },
  { name: 'AliExpress Portals', host: /(^|\.)s\.click\.aliexpress\.com$/, click: /./, merchants: /^aliexpress\.(com|us|ru)$/ },
  { name: 'TradeTracker', host: /(^|\.)tc\.tradetracker\.net$/, click: /./, merchants: /^tradetracker\.com$/ },
  { name: 'Commission Factory', host: /(^|\.)t\.cfjump\.com$/, click: /./, merchants: /^commissionfactory\.com$/ }
];

const AFFILIATE_COOKIE_HINT = /^(_aw_|aw_|awc|cjevent|cje|LinkshareID|ranSiteID|ranMID|ranEAID|irclickid|_ir|IR_|sas_|MERCHANT|clickbank|q\d*hop|epn|pjn|AVOL_|tduid|TRADEDOUBLER|cf_jump|amzn-tag|aff_|affiliate)/i;

function matchAffiliate(urlString) {
  let u;
  try { u = new URL(urlString); } catch { return null; }
  const host = u.hostname.toLowerCase();
  const pathAndQuery = `${u.pathname}${u.search}`;
  for (const n of AFFILIATE_NETWORKS) {
    if (!n.host.test(host)) continue;
    if (n.impression && n.impression.test(pathAndQuery)) {
      return { network: n.name, kind: 'impression', host, affiliateId: n.idParam ? u.searchParams.get(n.idParam) : null, merchants: n.merchants };
    }
    // Amazon/eBay host patterns match the merchant site itself; only URLs carrying the affiliate parameter count
    const target = n.click.source.startsWith('[?&]') ? u.search : pathAndQuery;
    if (n.click.test(target)) {
      return { network: n.name, kind: 'click', host, affiliateId: n.idParam ? u.searchParams.get(n.idParam) : null, merchants: n.merchants };
    }
  }
  return null;
}

function shortUrl(urlString, max = 160) {
  return urlString.length > max ? `${urlString.substring(0, max)}…` : urlString;
}

/**
 * Separates disclosed affiliate links (the scanned URL itself redirects through an affiliate network,
 * i.e. the visitor chose to follow it) from affiliate click URLs fired in the background while the page
 * loads without any user interaction - the signature of cookie stuffing.
 */
function analyzeAffiliate({ redirectChain, requests, hiddenElements, cookieItems, targetDomain, browserInspected }) {
  const isOwnDomain = (host, merchants) => {
    const domain = getRegistrableDomain(host) || host;
    return domain === targetDomain || (merchants && merchants.test(targetDomain || ''));
  };

  // 1. Navigation chain (user-chosen link)
  const navigation = [];
  (redirectChain || []).forEach((hop, index) => {
    const m = matchAffiliate(hop.url);
    if (m && m.kind === 'click') {
      navigation.push({ network: m.network, affiliateId: m.affiliateId, url: shortUrl(hop.url), hop: index + 1 });
    }
  });

  // 2. Background requests while rendering (no clicks are ever performed by the scanner)
  const hiddenByUrl = new Map((hiddenElements || []).map((h) => [h.url, h]));
  const background = [];
  const impressions = [];
  for (const req of requests || []) {
    if (req.navigation && req.mainFrame) continue; // the main page navigation itself
    const m = matchAffiliate(req.url);
    if (!m || isOwnDomain(m.host, m.merchants)) continue;
    const hidden = hiddenByUrl.get(req.url);
    const entry = {
      network: m.network,
      affiliateId: m.affiliateId,
      url: shortUrl(req.url),
      resourceType: req.type,
      frame: req.mainFrame ? 'main' : 'sub-frame',
      hidden: hidden ? `${hidden.tag} (${hidden.reasons.join(', ')})` : null
    };
    if (m.kind === 'impression') {
      if (impressions.length < 20) impressions.push(entry);
    } else if (background.length < 30 && !background.some((b) => b.url === entry.url)) {
      background.push(entry);
    }
  }

  // Hidden elements pointing at click URLs that never produced a captured request (e.g. lazy or blocked)
  for (const h of hiddenElements || []) {
    const m = matchAffiliate(h.url);
    if (!m || m.kind !== 'click' || isOwnDomain(m.host, m.merchants)) continue;
    if (background.some((b) => b.url === shortUrl(h.url))) continue;
    background.push({ network: m.network, affiliateId: m.affiliateId, url: shortUrl(h.url), resourceType: h.tag, frame: 'main', hidden: `${h.tag} (${h.reasons.join(', ')})` });
  }

  // 3. Affiliate / network cookies present after load
  const affiliateCookies = (cookieItems || [])
    .filter((c) => c.thirdParty && (AFFILIATE_NETWORKS.some((n) => n.host.test(c.domain) && !n.click.source.startsWith('[?&]')) || AFFILIATE_COOKIE_HINT.test(c.name)))
    .slice(0, 20)
    .map((c) => ({ name: c.name, domain: c.domain, lifetimeDays: c.lifetimeDays }));

  const suspectedStuffing = background.length > 0;
  const strongEvidence = background.some((b) => b.hidden || ['image', 'document', 'iframe', 'sub_frame', 'other'].includes(b.resourceType) || b.frame === 'sub-frame');
  const networks = [...new Set([...navigation, ...background].map((x) => x.network))];

  return {
    verdict: suspectedStuffing ? 'suspected-stuffing' : navigation.length ? 'affiliate-link' : impressions.length || affiliateCookies.length ? 'affiliate-tracking' : 'none',
    suspectedStuffing,
    confidence: suspectedStuffing ? (strongEvidence ? 'high' : 'medium') : null,
    networks,
    navigation,
    background,
    impressions,
    affiliateCookies,
    browserInspected,
    note: browserInspected
      ? 'Based on a single automated page load with no clicks. Stuffing that targets real visitors only (geo, frequency capping or bot detection) may not appear.'
      : 'The page could not be rendered in a browser, so only the redirect chain was checked for affiliate links.'
  };
}

// ---------------------------------------------------------------------------
// Bot protection / WAF block-page detection
// ---------------------------------------------------------------------------

/**
 * Signatures of block, challenge and rate-limit pages served by bot-protection and WAF products.
 * `body` patterns run against the HTML (and page title); `header` patterns against "name: value" lines.
 */
const BLOCK_SIGNATURES = [
  { provider: 'Imperva (Incapsula)', kind: 'block', body: /Incapsula incident ID|_Incapsula_Resource|Request unsuccessful\. Incapsula/i, header: /^x-iinfo:/im },
  { provider: 'Cloudflare', kind: 'challenge', body: /<title>Just a moment\.\.\.<\/title>|cf-chl-|challenge-platform\/|cf_chl_opt|Checking your browser before accessing/i, header: /^cf-mitigated:\s*challenge/im },
  { provider: 'Cloudflare', kind: 'block', body: /Attention Required! \| Cloudflare|Sorry, you have been blocked|cf-error-details|error code: 10(?:0\d|1\d|20)\b/i },
  { provider: 'Akamai', kind: 'block', body: /Access Denied[\s\S]{0,600}Reference\s*#\s*[\d.a-f]+|errors\.edgesuite\.net/i, header: /^server:\s*AkamaiGHost/im, requireBody: true },
  { provider: 'AWS WAF', kind: 'block', body: /Request blocked\.[\s\S]{0,400}Generated by cloudfront|awswaf|aws-waf-token/i, header: /^x-amzn-waf-action:/im },
  { provider: 'Sucuri', kind: 'block', body: /Sucuri WebSite Firewall - Access Denied|sucuri\.net\/privacy-policy|cloudproxy@sucuri/i, header: /^x-sucuri-block:/im },
  { provider: 'DataDome', kind: 'challenge', body: /geo\.captcha-delivery\.com|ct\.captcha-delivery\.com|dd=\{['"]rt['"]/i, header: /^x-datadome:|^x-dd-b:/im },
  { provider: 'HUMAN (PerimeterX)', kind: 'challenge', body: /px-captcha|_pxCaptcha|Press & Hold to confirm you are|perimeterx\.net\/[^"']*captcha/i },
  { provider: 'F5 BIG-IP ASM', kind: 'block', body: /The requested URL was rejected\. Please consult with your administrator[\s\S]{0,200}support ID/i },
  { provider: 'Azure Front Door WAF', kind: 'block', body: /The request is blocked\.[\s\S]{0,300}(?:x-azure-ref|Azure)/i },
  { provider: 'Barracuda WAF', kind: 'block', body: /barra_counter_session|BNI__BARRACUDA_LB_COOKIE|You have been blocked by the Barracuda/i },
  { provider: 'ModSecurity', kind: 'block', body: /This error was generated by Mod_Security|Not Acceptable![\s\S]{0,200}appropriate representation of the requested resource could not be found/i },
  { provider: 'Wordfence', kind: 'block', body: /Generated by Wordfence|Your access to this site has been limited by the site owner/i },
  { provider: 'Fastly / Varnish', kind: 'block', body: /<title>(?:Error )?40[13] (?:Forbidden|Unauthorized)<\/title>[\s\S]{0,800}Varnish cache server/i },
  { provider: 'Vercel', kind: 'challenge', body: /Vercel Security Checkpoint|x-vercel-mitigated/i, header: /^x-vercel-mitigated:\s*challenge/im },
  { provider: 'Generic CAPTCHA', kind: 'challenge', body: /<title>[^<]{0,60}(?:captcha|are you a (?:robot|human)|verify you are human|bot check)[^<]{0,60}<\/title>/i }
];

function headerLines(headers) {
  if (!headers) return '';
  const entries = typeof headers.entries === 'function' ? [...headers.entries()] : Object.entries(headers);
  return entries.map(([k, v]) => `${k.toLowerCase()}: ${v}`).join('\n');
}

/**
 * Removes <script> and <style> blocks. Repeats until nothing changes, so fragments left around a removed
 * block (e.g. "<scr<script></script>ipt>") can't join up into a new block, and replaces each block with a
 * space rather than nothing for the same reason.
 */
function removeScriptAndStyle(markup) {
  const blocks = /<script\b[\s\S]*?<\/script\b[^>]*>|<style\b[\s\S]*?<\/style\b[^>]*>/gi;
  let previous;
  do {
    previous = markup;
    markup = markup.replace(blocks, ' ');
  } while (markup !== previous);
  return markup;
}

/**
 * Replaces every tag with a space, like .replace(/<[^>]*>/g, ' ') but in linear time. The regex rescans
 * the rest of the page for each unclosed "<", so a page full of them could use up the Worker's CPU time.
 */
function stripTags(markup) {
  let out = '';
  let pos = 0;
  for (;;) {
    const open = markup.indexOf('<', pos);
    const close = open === -1 ? -1 : markup.indexOf('>', open);
    if (close === -1) return out + markup.substring(pos);
    out += `${markup.substring(pos, open)} `;
    pos = close + 1;
  }
}

/**
 * Decide whether a response is a bot-protection / WAF page rather than the real site.
 */
export function detectBotBlock({ status, headers, html, title }) {
  // Decode entities: Akamai writes "Reference&#32;#" and "errors&#46;edgesuite&#46;net"
  const text = decodeHtmlEntities(`${title ? `<title>${title}</title>\n` : ''}${(html || '').substring(0, 200_000)}`);
  const hdr = headerLines(headers);
  for (const sig of BLOCK_SIGNATURES) {
    const bodyHit = sig.body && sig.body.exec(text);
    const headerHit = sig.header && sig.header.exec(hdr);
    if (sig.requireBody ? bodyHit : (bodyHit || (headerHit && status >= 400))) {
      const evidence = [];
      if (bodyHit) evidence.push(`page content: "${stripTags(bodyHit[0]).replace(/[<>]/g, ' ').replace(/\s+/g, ' ').trim().substring(0, 90)}"`);
      if (headerHit) evidence.push(`header ${headerHit[0].trim().substring(0, 80)}`);
      if (status) evidence.push(`HTTP ${status}`);
      // A "block" page that asks the visitor to solve a CAPTCHA is really a challenge
      const kind = sig.kind === 'block' && /captcha|additional security check|verify (?:that )?you are (?:a )?human|i am human/i.test(text) ? 'challenge' : sig.kind;
      return { blocked: true, provider: sig.provider, kind, statusCode: status ?? null, evidence };
    }
  }
  // Generic: an error status with a tiny page that talks about being blocked
  // Visible text for the heuristic below (never rendered as HTML). End tags may carry whitespace or junk
  // ("</script >"), and stray angle brackets from malformed markup are dropped too.
  const visible = stripTags(removeScriptAndStyle(html || ''))
    .replace(/[<>]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if ((status === 403 || status === 429 || status === 503) && visible.length < 2000 && /access denied|forbidden|blocked|too many requests|rate limit|unusual traffic|not authori[sz]ed/i.test(visible)) {
    return {
      blocked: true,
      provider: 'Unidentified',
      kind: status === 429 ? 'rate-limit' : 'block',
      statusCode: status,
      evidence: [`HTTP ${status}`, `page content: "${visible.substring(0, 90)}"`]
    };
  }
  if (status === 429) return { blocked: true, provider: 'Unidentified', kind: 'rate-limit', statusCode: 429, evidence: ['HTTP 429 Too Many Requests'] };
  return { blocked: false };
}

function summarizeBlock(fetchResult, browserResult) {
  const fetchBlocked = !!fetchResult?.blocked;
  const browserBlocked = !!browserResult?.blocked;
  if (!fetchBlocked && !browserBlocked) return { blocked: false, fetchBlocked: false, browserBlocked: browserResult ? false : null };
  const primary = browserBlocked ? browserResult : fetchResult;
  const scope = fetchBlocked && browserBlocked ? 'both' : fetchBlocked ? 'scanner-request' : 'browser';
  const kindText = { challenge: 'served a bot challenge', 'rate-limit': 'rate-limited the scan', block: 'blocked the scan' }[primary.kind] || 'blocked the scan';
  const message = scope === 'both'
    ? `${primary.provider} ${kindText}. Results describe the block page, not the real site.`
    : scope === 'scanner-request'
      ? `${primary.provider} ${kindText} for the scanner's direct request, but the browser loaded the page. Page analysis uses the rendered page; header and cookie results may describe the block response.`
      : `${primary.provider} ${kindText} in the browser, but the scanner's direct request got through. Screenshot, cookies, off-domain resources and affiliate results may describe the block page.`;
  return {
    blocked: true,
    provider: primary.provider,
    kind: primary.kind,
    scope,
    fetchBlocked,
    browserBlocked: browserResult ? browserBlocked : null,
    statusCode: primary.statusCode,
    evidence: [...new Set([...(fetchResult?.evidence || []).map((e) => `scanner: ${e}`), ...(browserResult?.evidence || []).map((e) => `browser: ${e}`)])].slice(0, 6),
    message
  };
}

// ---------------------------------------------------------------------------
// Findings + scoring
// ---------------------------------------------------------------------------

const SEVERITY_WEIGHTS = { critical: 30, high: 15, medium: 7, low: 3, info: 0 };
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

function buildFindings(report) {
  const findings = [];
  const add = (severity, category, title, detail) => findings.push({ severity, category, title, detail });

  // Scan limitations (informational: not a weakness of the site)
  if (report.scanBlocked?.blocked) {
    add('info', 'Scan', `Scan ${report.scanBlocked.kind === 'challenge' ? 'challenged' : report.scanBlocked.kind === 'rate-limit' ? 'rate-limited' : 'blocked'} by ${report.scanBlocked.provider}`, report.scanBlocked.message);
  }

  // Redirects
  const r = report.redirects;
  if (r.httpsDowngrade) add('high', 'Redirects', 'HTTPS to HTTP downgrade in redirect chain', 'A redirect sends visitors from an encrypted URL to an unencrypted one.');
  if (r.crossDomain) add('low', 'Redirects', 'Redirects to a different domain', `Final destination: ${report.summary.finalUrl}`);
  if (r.count >= 4) add('low', 'Redirects', `Long redirect chain (${r.count} hops)`, 'Long chains slow page loads and can hide malicious hops.');
  if (r.error) add('medium', 'Redirects', 'Redirect chain could not be completed', r.error);

  // Transport
  const finalIsHttps = (report.summary.finalUrl || '').startsWith('https:');
  if (!finalIsHttps) add('high', 'Transport', 'Page is served over plain HTTP', 'Traffic to the final URL is not encrypted.');
  if (report.http.httpsEnforcement?.checked && !report.http.httpsEnforcement.enforced) {
    add('medium', 'Transport', 'HTTP is not redirected to HTTPS', `http://${report.target.hostname}/ returned ${report.http.httpsEnforcement.statusCode} without redirecting to HTTPS.`);
  }

  // TLS
  const tls = report.tls;
  if (tls.probed) {
    if (tls.versions.tls1_0) add('medium', 'TLS', 'TLS 1.0 is enabled', 'TLS 1.0 is deprecated (RFC 8996) and vulnerable to downgrade attacks.');
    if (tls.versions.tls1_1) add('medium', 'TLS', 'TLS 1.1 is enabled', 'TLS 1.1 is deprecated (RFC 8996).');
    if (!tls.versions.tls1_3) add('low', 'TLS', 'TLS 1.3 is not supported', 'TLS 1.3 offers faster handshakes and removes legacy cryptography.');
    if (!tls.versions.tls1_2 && !tls.versions.tls1_3) add('critical', 'TLS', 'No modern TLS version supported', 'Neither TLS 1.2 nor TLS 1.3 negotiated.');
    if (tls.tls12Cipher && /(-SHA$|DES|RC4|^AES)/.test(tls.tls12Cipher)) {
      add('low', 'TLS', `Weak preferred TLS 1.2 cipher: ${tls.tls12Cipher}`, 'Prefer ECDHE with AES-GCM or ChaCha20-Poly1305.');
    }
  }
  {
    const cert = tls.certificate;
    if (cert && !cert.error) {
      if (cert.expired) add('critical', 'Certificate', 'Certificate has expired', `Expired on ${cert.validTo}.`);
      else if (cert.daysRemaining < 14) add('medium', 'Certificate', `Certificate expires in ${cert.daysRemaining} days`, `Valid until ${cert.validTo}.`);
      if (cert.notYetValid) add('high', 'Certificate', 'Certificate is not yet valid', `Valid from ${cert.validFrom}.`);
      if (cert.selfSigned) add('high', 'Certificate', 'Self-signed certificate', 'Browsers will not trust this certificate.');
      if (cert.hostnameMatch === false) add('high', 'Certificate', 'Certificate does not match hostname', `Names: ${(cert.subjectAltNames || []).slice(0, 5).join(', ')}`);
      if (/sha1|md5/i.test(cert.signatureAlgorithm || '')) add('high', 'Certificate', `Weak signature algorithm (${cert.signatureAlgorithm})`, 'SHA-1 and MD5 signatures are broken.');
      if (cert.keyAlgorithm === 'RSA' && cert.keySize && cert.keySize < 2048) add('high', 'Certificate', `Weak RSA key (${cert.keySize} bits)`, 'RSA keys below 2048 bits are considered insecure.');
    }
  }

  // Headers
  for (const h of report.http.securityHeaders || []) {
    if (h.status === 'missing') {
      const severity = h.name === 'Strict-Transport-Security' || h.name === 'Content-Security-Policy' ? 'medium' : 'low';
      add(severity, 'Security headers', `Missing ${h.name}`, h.note);
    } else if (h.status === 'weak') {
      add('low', 'Security headers', `Weak ${h.name}`, h.note);
    }
  }
  const server = report.http.headers?.server || '';
  const poweredBy = report.http.headers?.['x-powered-by'];
  if (/\d\.\d/.test(server)) add('low', 'Information disclosure', 'Server header discloses version', `Server: ${server}`);
  if (poweredBy) add('low', 'Information disclosure', 'X-Powered-By header discloses technology', `X-Powered-By: ${poweredBy}`);
  if (report.http.headers?.['x-aspnet-version']) add('low', 'Information disclosure', 'X-AspNet-Version header present', report.http.headers['x-aspnet-version']);

  // Cookies
  const cookieItems = report.cookies?.items || [];
  const firstPartyWithIssues = cookieItems.filter((c) => !c.thirdParty && c.issues.length);
  const exposedSession = firstPartyWithIssues.filter((c) => (c.category === 'Session' || c.category === 'Security') && c.issues.some((i) => /HttpOnly|Secure/.test(i)));
  if (exposedSession.length) {
    add('medium', 'Cookies', `${exposedSession.length} session/security cookie(s) without HttpOnly or Secure`, exposedSession.slice(0, 5).map((c) => `${c.name}: ${c.issues.join(', ')}`).join('; '));
  }
  const otherFlagIssues = firstPartyWithIssues.filter((c) => !exposedSession.includes(c));
  if (otherFlagIssues.length) {
    add('low', 'Cookies', `${otherFlagIssues.length} first-party cookie(s) missing security attributes`, otherFlagIssues.slice(0, 5).map((c) => `${c.name}: ${c.issues.join(', ')}`).join('; '));
  }
  const tracking = cookieItems.filter((c) => c.category === 'Analytics' || c.category === 'Marketing');
  if (report.cookies?.tracking) {
    const vendors = [...new Set(tracking.map((c) => c.vendor).filter(Boolean))];
    add('low', 'Privacy', `${report.cookies.tracking} tracking cookie(s) set on first visit without user interaction`,
      `${vendors.length ? `Vendors: ${vendors.join(', ')}. ` : ''}Analytics/marketing cookies set before consent may conflict with GDPR / ePrivacy requirements.`);
  }
  if (report.cookies?.thirdParty) {
    add('info', 'Privacy', `${report.cookies.thirdParty} third-party cookie(s)`, `Domains: ${report.cookies.thirdPartyDomains.slice(0, 8).join(', ')}`);
  }

  // Content
  const content = report.content;
  if (content.mixedContent?.length) add('medium', 'Content', 'Mixed content', `${content.mixedContent.length} resource(s) loaded over HTTP on an HTTPS page.`);
  if (content.insecureForms?.length) add('high', 'Content', 'Form submits to HTTP', content.insecureForms.slice(0, 3).join(', '));
  if (content.hasPasswordField && !finalIsHttps) add('critical', 'Content', 'Password field on unencrypted page', 'Credentials would be sent in clear text.');
  const off = report.offDomain;
  if (off?.browserInspected) {
    if (off.scriptsWithoutSri) add('low', 'Third-party content', 'Third-party scripts without Subresource Integrity', `${off.scriptsWithoutSri} script(s) from other domains have no integrity attribute (tag managers excluded, since they change constantly).`);
  } else if (content.scripts?.withoutSri?.length) {
    add('low', 'Content', 'Third-party scripts without Subresource Integrity', `${content.scripts.withoutSri.length} external script(s) lack an integrity attribute.`);
  }
  if (off?.scriptDomainCount) {
    const names = off.domains.filter((d) => d.scriptCount && !d.related).slice(0, 8).map((d) => d.vendor ? `${d.domain} (${d.vendor})` : d.domain);
    add(off.scriptDomainCount > 15 ? 'medium' : 'info', 'Third-party content', `Scripts execute from ${off.scriptDomainCount} other domain(s)`,
      `Third-party scripts run with full access to the page, its cookies and form data. ${names.join(', ')}${off.scriptDomainCount > 8 ? ', …' : ''}`);
  }
  const ipScripts = (off?.domains || []).filter((d) => d.ipLiteral && d.scriptCount);
  if (ipScripts.length) add('medium', 'Third-party content', 'Scripts loaded from a raw IP address', ipScripts.map((d) => d.domain).join(', '));
  const unknownScripts = (off?.scripts || []).filter((sc) => sc.category === 'Unclassified' && !sc.related);
  if (unknownScripts.length) add('info', 'Third-party content', `${unknownScripts.length} script(s) from unrecognised third-party domains`, [...new Set(unknownScripts.map((sc) => sc.domain))].slice(0, 8).join(', '));
  if (off?.insecureRequests) add('medium', 'Third-party content', `${off.insecureRequests} off-domain request(s) over plain HTTP`, 'Resources fetched without encryption on an HTTPS page can be tampered with in transit (browsers block most of them as mixed content).');
  if (report.securityTxt && !report.securityTxt.present) add('info', 'Disclosure', 'No security.txt', 'Publish /.well-known/security.txt (RFC 9116) so researchers can report issues.');

  // Technologies
  for (const tech of report.technologies || []) {
    for (const v of tech.vulnerabilities) {
      add(v.severity, 'Dependencies', `${tech.name} ${tech.version} is vulnerable / outdated`, `${v.note}${v.advisories.length ? ` (${v.advisories.join(', ')})` : ''}`);
    }
  }

  // CMS / platform
  for (const p of report.cms?.platforms || []) {
    const v = p.version ? `${p.name} ${p.version}` : p.name;
    if (p.support.status === 'insecure') add('high', 'CMS', `${v} has known security vulnerabilities`, `${p.support.label}. Latest release: ${p.support.latest || 'n/a'}.`);
    else if (p.support.status === 'end-of-life') add('high', 'CMS', `${v} is end-of-life`, `${p.support.label}. It no longer receives security fixes.`);
    else if (p.support.status === 'outdated') add('medium', 'CMS', `${v} is not the latest release`, `${p.support.label}${p.support.latest ? `. Latest: ${p.support.latest}` : ''}.`);
    if (p.versionDisclosed && p.version) add('low', 'Information disclosure', `${p.name} version disclosed`, `Version ${p.version} is published via ${p.versionSource}. Removing it makes targeted attacks slightly harder.`);
  }

  // Affiliate activity
  const aff = report.affiliate;
  if (aff?.suspectedStuffing) {
    const first = aff.background[0];
    add(aff.confidence === 'high' ? 'high' : 'medium', 'Affiliate fraud',
      `Possible cookie stuffing: ${aff.background.length} affiliate click request(s) fired without user interaction`,
      `Networks: ${[...new Set(aff.background.map((b) => b.network))].join(', ')}. Example: ${first.resourceType}${first.hidden ? ` via hidden ${first.hidden}` : ''} → ${first.url}`);
  }
  if (aff?.navigation?.length) {
    add('info', 'Affiliate', `Link passes through an affiliate network (${[...new Set(aff.navigation.map((n) => n.network))].join(', ')})`,
      `The scanned URL earns affiliate commission for its publisher${aff.navigation[0].affiliateId ? ` (affiliate ID ${aff.navigation[0].affiliateId})` : ''}. This is normal for affiliate links the visitor chooses to open.`);
  }

  // Domain
  const reg = report.domain.registration;
  if (reg?.success && reg.ageDays !== null) {
    if (reg.ageDays < 30) add('high', 'Domain', `Domain registered ${reg.ageDays} day(s) ago`, 'Newly registered domains are frequently used for phishing and malware.');
    else if (reg.ageDays < 180) add('medium', 'Domain', `Domain is young (${reg.ageDays} days)`, 'Domains under six months old carry elevated risk.');
  }
  if (reg?.success && reg.daysUntilExpiry !== null && reg.daysUntilExpiry < 30) add('low', 'Domain', `Domain expires in ${reg.daysUntilExpiry} day(s)`, reg.expires);
  const dns = report.domain.dns;
  if (dns && !dns.skipped) {
    if (!dns.dmarc) add('low', 'Email security', 'No DMARC record', `_dmarc.${report.target.registrableDomain} has no v=DMARC1 TXT record.`);
    else if (/p=none/i.test(dns.dmarc)) add('info', 'Email security', 'DMARC policy is p=none', 'Spoofed mail is reported but not rejected.');
    if (!dns.spf) add('low', 'Email security', 'No SPF record', 'The domain does not publish an SPF policy.');
    else if (/\+all/i.test(dns.spf)) add('high', 'Email security', 'SPF allows any sender (+all)', dns.spf);
    if (dns.dnssec === false) add('info', 'DNS', 'DNSSEC not validated', 'DNS answers for this host are not DNSSEC-signed.');
    if (!dns.caa?.length) add('info', 'DNS', 'No CAA record', 'Any certificate authority may issue certificates for this domain.');
  }

  // Domain blocklists (HaGeZi)
  const blockMatches = report.blocklists?.matches || [];
  const SITE_BLOCK_SEVERITY = { threat: 'critical', fake: 'high', popup: 'medium' };
  const RESOURCE_BLOCK_SEVERITY = { threat: 'high', fake: 'medium', popup: 'low' };
  const describeHits = (hits) => [...new Map(hits.map((m) => [m.host, m])).values()].slice(0, 6)
    .map((m) => (m.host === m.matchedDomain ? m.host : `${m.host} (via ${m.matchedDomain})`)).join(', ');
  for (const category of ['threat', 'fake', 'popup']) {
    const siteHits = blockMatches.filter((m) => m.category === category && m.role !== 'resource');
    if (siteHits.length) {
      const listName = siteHits[0].listName;
      const where = siteHits.some((m) => m.role === 'target') ? 'The scanned domain' : 'A domain in the redirect chain';
      add(SITE_BLOCK_SEVERITY[category], 'Blocklists', `${where} is on the HaGeZi ${listName} blocklist`,
        `${describeHits(siteHits)}. DNS filters using this list block the site for their users.`);
    }
    const siteHosts = new Set(siteHits.map((m) => m.matchedDomain));
    const resourceHits = blockMatches.filter((m) => m.category === category && m.role === 'resource' && !siteHosts.has(m.matchedDomain));
    if (resourceHits.length) {
      const domains = new Set(resourceHits.map((m) => m.matchedDomain));
      add(RESOURCE_BLOCK_SEVERITY[category], 'Blocklists', `Page contacts ${domains.size} domain(s) on the HaGeZi ${resourceHits[0].listName} blocklist`,
        `${describeHits(resourceHits)}${domains.size > 6 ? ', …' : ''}`);
    }
  }

  // Network reputation
  for (const ip of report.network.ips || []) {
    if (typeof ip.abuseConfidenceScore === 'number' && ip.abuseConfidenceScore >= 50) {
      add(ip.abuseConfidenceScore >= 80 ? 'high' : 'medium', 'Reputation', `Hosting IP ${ip.ip} has abuse score ${ip.abuseConfidenceScore}%`, `${ip.abuseTotalReports} AbuseIPDB report(s).`);
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  return findings;
}

function scoreFindings(findings) {
  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHTS[f.severity] || 0), 0);
  const securityScore = Math.max(0, 100 - penalty);
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const riskLevel = counts.critical > 0 || securityScore < 25 ? 'critical'
    : counts.high > 0 || securityScore < 50 ? 'high'
      : securityScore < 75 ? 'medium' : 'low';
  return { securityScore, riskLevel, counts };
}

// ---------------------------------------------------------------------------
// Optional AI assessment
// ---------------------------------------------------------------------------

// Reasoning models (gpt-oss, gemma) spend part of this on thinking before they answer; when it is too low the
// answer comes back empty or cut off. Only the tokens actually generated are billed.
export const AI_MAX_TOKENS = 4096;

/**
 * Read the JSON object a model was asked for. Some models return it already parsed, others as text that may
 * have extra words around it. Throws when there is no valid JSON.
 */
export function parseAiJson(output) {
  if (typeof output === 'object') return output;
  const start = output.indexOf('{');
  const end = output.lastIndexOf('}');
  return JSON.parse(start >= 0 && end > start ? output.substring(start, end + 1) : output);
}

async function runAiAssessment(env, model, report) {
  if (!env?.AI) return { success: false, error: 'AI service not available', analysis: null };
  const compact = {
    url: report.target.url,
    finalUrl: report.summary.finalUrl,
    redirects: report.redirects.chain.map((h) => `${h.statusCode} ${h.url}`),
    tls: report.tls.probed ? report.tls.versions : report.tls.browser ? `Browser connected with ${report.tls.browser.version}; other versions not tested` : report.tls.error,
    certificate: report.tls.certificate ? { issuer: report.tls.certificate.issuer?.O || report.tls.certificate.issuer?.CN, daysRemaining: report.tls.certificate.daysRemaining } : null,
    domainAgeDays: report.domain.registration?.ageDays ?? null,
    registrar: report.domain.registration?.registrar ?? null,
    cdn: report.network.cdn.providers.map((p) => p.name),
    hosting: report.network.ips.map((i) => `${i.ip} AS${i.asn ?? '?'} ${i.asnName ?? ''}`),
    technologies: report.technologies.slice(0, 25).map((t) => `${t.name}${t.version ? ` ${t.version}` : ''}`),
    scanBlocked: report.scanBlocked?.blocked ? `${report.scanBlocked.provider} ${report.scanBlocked.kind} (${report.scanBlocked.scope}); results may describe the block page` : null,
    cms: (report.cms?.platforms || []).map((p) => `${p.name}${p.version ? ` ${p.version}` : ''} (${p.support.status})`),
    offDomain: report.offDomain ? { domains: report.offDomain.domainCount, scriptDomains: report.offDomain.scriptDomainCount, scriptsWithoutSri: report.offDomain.scriptsWithoutSri, byCategory: report.offDomain.byCategory } : null,
    affiliate: report.affiliate ? { verdict: report.affiliate.verdict, networks: report.affiliate.networks, backgroundRequests: report.affiliate.background.length } : null,
    cookies: report.cookies ? { total: report.cookies.total, thirdParty: report.cookies.thirdParty, tracking: report.cookies.tracking, byCategory: report.cookies.byCategory } : null,
    blocklists: report.blocklists?.checked
      ? { listsChecked: report.blocklists.lists.filter((l) => !l.error).map((l) => l.name), matches: report.blocklists.matches.slice(0, 15).map((m) => `${m.role} ${m.host} on ${m.listName}`) }
      : null,
    findings: report.findings.slice(0, 25).map((f) => `[${f.severity}] ${f.title}`),
    pageTitle: report.content.title
  };

  const prompt = `You are a web application security analyst. Assess this passive URL scan and respond ONLY with JSON:
{
  "riskLevel": "low|medium|high|critical",
  "securityScore": <0-100, higher is safer>,
  "summary": "<2-3 sentence overall assessment>",
  "phishingLikelihood": "low|medium|high",
  "keyRisks": ["<risk>", "..."],
  "recommendations": ["<action>", "..."]
}
Consider domain age, redirects, TLS posture, outdated dependencies, missing security headers, hosting reputation and domain blocklist listings (a target listed on a threat intelligence or fake-site list is strong evidence of phishing, malware or fraud). Do not invent facts not present in the data.

Scan data:
${JSON.stringify(compact)}`;

  try {
    const response = await env.AI.run(model, {
      messages: [
        { role: 'system', content: 'You are a cybersecurity expert. Respond only with valid JSON, no markdown formatting or code blocks.' },
        { role: 'user', content: prompt }
      ],
      max_tokens: AI_MAX_TOKENS,
      temperature: 0.2
    });
    const text = response?.response ?? response?.choices?.[0]?.message?.content ?? null;
    if (!text) return { success: false, error: 'AI response was empty', analysis: null, model };
    const analysis = parseAiJson(text);
    return { success: true, error: null, analysis, model, timestamp: new Date().toISOString() };
  } catch (error) {
    return { success: false, error: `AI assessment failed: ${error.message}`, analysis: null, model };
  }
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

/**
 * Runs a full URL scan.
 *
 * @param {string} rawTarget - The raw (possibly encoded) target from the request
 * @param {object} options
 * @param {object} options.env - Worker env (AI, BROWSER bindings)
 * @param {Function} [options.connect] - cloudflare:sockets connect()
 * @param {object} [options.puppeteer] - @cloudflare/puppeteer default export
 * @param {boolean} [options.enableAI]
 * @param {string} [options.aiModel]
 * @param {boolean} [options.screenshot]
 * @param {string} [options.radarApiUrl]
 * @param {string} [options.radarToken]
 * @param {string} [options.abuseApiUrl]
 * @param {string} [options.abuseApiKey]
 * @returns {Promise<{ status: number, body: object }>}
 */
export async function runUrlScan(rawTarget, options = {}) {
  const started = Date.now();
  const decoded = decodeScanTarget(rawTarget);
  if (!decoded.ok) {
    return { status: 400, body: { scanType: 'url', error: `Invalid URL: ${decoded.error}` } };
  }

  const validation = validateScanTarget(decoded.url);
  if (!validation.ok) {
    return { status: 400, body: { scanType: 'url', error: `URL not allowed: ${validation.error}`, input: { encoding: decoded.encoding, url: decoded.url } } };
  }

  const target = validation.url;
  const hostname = target.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const registrableDomain = getRegistrableDomain(hostname);

  // Phase 1: DNS + RDAP (DNS also gates the SSRF check)
  const [dns, registration] = await Promise.all([
    collectDns(hostname, registrableDomain),
    lookupRdap(registrableDomain, { connect: options.connect })
  ]);

  const resolvedIps = isIpLiteral(hostname) ? [hostname] : [...dns.a, ...dns.aaaa];
  if (!isIpLiteral(hostname) && resolvedIps.length === 0) {
    return {
      status: 422,
      body: { scanType: 'url', error: `Hostname ${hostname} does not resolve (no A/AAAA records)`, input: { encoding: decoded.encoding, url: target.href }, domain: { registration, dns } }
    };
  }
  if (resolvedIps.some((ip) => !isPublicIp(ip))) {
    return {
      status: 400,
      body: { scanType: 'url', error: `URL not allowed: ${hostname} resolves to a private or reserved IP address`, input: { encoding: decoded.encoding, url: target.href } }
    };
  }

  // Blocklists download (first scan per isolate) while the target is being probed
  const blocklistsLoaded = options.domainBlocklists === false ? null : loadBlocklists();

  // Phase 2: everything that talks to the target, in parallel
  const tlsPort = target.protocol === 'https:' && target.port ? Number.parseInt(target.port, 10) : 443;
  const wantScreenshot = options.screenshot !== false;

  const behindCloudflare = resolvedIps.some(isCloudflareIp);
  const tlsSkipReason = behindCloudflare
    ? 'Host is served from Cloudflare IP space. Cloudflare Workers cannot open raw TCP connections to Cloudflare addresses, so supported TLS versions cannot be probed. TLS versions for Cloudflare-proxied sites are set by the zone\'s Minimum TLS Version setting.'
    : null;

  const [redirects, httpsEnforcement, tlsProbe, ipIntel, screenshot] = await Promise.all([
    followRedirects(target.href),
    target.port === '' ? checkHttpsEnforcement(hostname) : Promise.resolve({ checked: false }),
    probeTls(options.connect, hostname, tlsPort, { skipReason: tlsSkipReason }),
    lookupIpIntel(resolvedIps, options),
    wantScreenshot ? captureScreenshot(options.puppeteer, options.env, target.href, registrableDomain) : Promise.resolve({ success: false, error: 'Screenshot not requested' })
  ]);

  const tls = { ...tlsProbe, behindCloudflare };
  tls.postQuantum = resolvePostQuantum(tlsProbe.postQuantum, screenshot.success ? screenshot._connections : null, hostname, tlsPort);
  if (!tls.probed && screenshot.success) {
    tls.browser = describeBrowserTls(screenshot._connections?.get(`${hostname}:${tlsPort}`));
  }

  // Certificate fallbacks when the live handshake could not be inspected: the browser's, then Certificate Transparency
  if (!tls.certificate || tls.certificate.error) {
    const served = screenshot.success ? parseBrowserCertificates(screenshot._certificates, hostname) : null;
    if (served) {
      tls.certificate = served.certificate;
      tls.chain = served.chain;
      tls.certificateNote = null;
    }
  }
  if (!tls.certificate || tls.certificate.error) {
    const ct = await lookupCtCertificate(hostname);
    if (ct.certificate) {
      tls.certificate = ct.certificate;
      tls.certificateNote = 'Certificate taken from public Certificate Transparency logs (most recently issued, currently valid certificate for this hostname). ' +
        (behindCloudflare ? 'Cloudflare may be serving a different one of the certificates it holds for this host.' : 'It could not be read from a live handshake.');
    } else {
      tls.certificateNote = [tls.certificateNote, ct.error].filter(Boolean).join(' ');
    }
  }

  const finalResponse = redirects.response;
  const finalUrl = redirects.finalUrl;
  const finalIsHttps = finalUrl.startsWith('https:');
  const headers = finalResponse?.headers || new Headers();
  const body = finalResponse ? await readBodyLimited(finalResponse).catch(() => ({ text: '', truncated: false, bytes: 0 })) : { text: '', truncated: false, bytes: 0 };
  const isHtml = /html|xml/i.test(headers.get('content-type') || '') || /^\s*<(!doctype|html)/i.test(body.text);

  // Bot protection / WAF: check the scanner's own request and the browser's page load separately
  const fetchBlock = detectBotBlock({ status: finalResponse?.status, headers, html: body.text });
  const browserBlock = screenshot.success
    ? detectBotBlock({ status: screenshot._mainStatus, headers: screenshot._mainHeaders, html: screenshot._html, title: screenshot._title })
    : null;
  const scanBlocked = summarizeBlock(fetchBlock, browserBlock);
  // If only the scanner's request was blocked, analyse the page the browser actually rendered
  const useRendered = fetchBlock.blocked && browserBlock && !browserBlock.blocked && !!screenshot._html;
  const pageHtml = useRendered ? screenshot._html : (isHtml ? body.text : '');
  const pageIsHtml = useRendered || isHtml;
  if (scanBlocked.blocked) scanBlocked.analysedRenderedPage = useRendered;

  let securityTxt = null;
  try {
    securityTxt = await checkSecurityTxt(new URL(finalUrl).origin);
  } catch { /* ignore */ }

  const headerCookies = redirects.chain.flatMap((hop) => (hop._setCookies || []).map((h) => parseSetCookie(h, hop.url)));
  const cookieReport = analyzeCookies({
    headerCookies,
    browserCookies: screenshot.success ? screenshot._cookies : null,
    targetDomain: registrableDomain || hostname,
    isHttps: finalIsHttps
  });
  const cookies = cookieReport.items;
  const offDomain = analyzeOffDomain({
    requests: screenshot.success ? screenshot._requests : [],
    responses: screenshot.success ? screenshot._responses : null,
    domResources: screenshot.success ? screenshot._domResources : [],
    html: pageHtml,
    pageUrl: finalUrl,
    targetDomain: registrableDomain || hostname,
    browserInspected: !!screenshot.success,
    certificateNames: tls.certificate?.subjectAltNames || []
  });
  // Library versions read from script file banners (first- and third-party scripts the browser loaded)
  const bannerLibraries = [];
  if (screenshot.success && screenshot._responses) {
    for (const [resUrl, meta] of screenshot._responses) {
      const banner = identifyScriptBanner(meta.banner);
      if (banner) bannerLibraries.push({ ...banner, url: resUrl });
    }
  }
  for (const sc of offDomain.scripts) delete sc._banner;

  const technologies = fingerprintTechnologies({
    headers,
    html: pageHtml,
    cookies,
    runtimeLibraries: screenshot.runtimeLibraries,
    renderedRequests: screenshot._requests,
    bannerLibraries
  });

  const cms = await analyzeCms({
    technologies,
    html: pageHtml,
    renderedHtml: screenshot.success ? screenshot._html : null,
    headers,
    renderedRequests: screenshot.success ? screenshot._requests : [],
    finalUrl
  });

  const altSvc = headers.get('alt-svc') || '';
  const http2 = tls.alpn === 'h2' || dns.httpsRecordAlpn?.includes('h2') ? true : (tls.probed && tls.alpn ? false : null);
  const quic = describeQuic({
    connections: screenshot.success ? screenshot._connections : null,
    keys: [`${hostname}:${tlsPort}`, ...(finalIsHttps ? [`${safeHost(finalUrl)}:${new URL(finalUrl).port || 443}`] : [])],
    altSvc: altSvc || screenshot._mainHeaders?.['alt-svc'],
    dnsAlpn: dns.httpsRecordAlpn,
    responded: !!finalResponse || !!screenshot._mainHeaders
  });
  const http3 = quic.status === 'confirmed' || quic.status === 'advertised' ? true : null;
  const httpVersionEvidence = [
    ...(finalResponse ? ['HTTP/1.1: response received by scanner'] : []),
    ...(tls.alpn ? [`TLS ALPN negotiated "${tls.alpn}"`] : []),
    ...(dns.httpsRecordAlpn?.length ? [`DNS HTTPS record alpn=${dns.httpsRecordAlpn.join(',')}`] : []),
    ...(altSvc ? [`Alt-Svc: ${altSvc.substring(0, 120)}`] : []),
    ...(quic.status === 'confirmed' ? ['HTTP/3: browser connected over QUIC'] : [])
  ];

  // Domain blocklists: the target, every redirect hop, then every host the page contacted
  const blocklistHosts = [
    { host: hostname, role: 'target' },
    ...redirects.chain.map((hop) => ({ host: safeHost(hop.url), role: 'redirect' })),
    { host: safeHost(finalUrl), role: 'redirect' },
    ...(screenshot.success ? screenshot._requests || [] : []).map((req) => ({ host: safeHost(req.url), role: 'resource' })),
    ...offDomain.domains.flatMap((d) => [d.domain, ...(d.hosts || [])].map((host) => ({ host, role: 'resource' })))
  ].filter((h) => h.host);
  const blocklists = blocklistsLoaded !== null
    ? await checkDomainBlocklists(blocklistsLoaded, blocklistHosts).catch((err) => ({ checked: false, matches: [], lists: [], error: err.message }))
    : { checked: false, matches: [], lists: [], error: 'Blocklist check disabled' };

  const asnNames = ipIntel.map((i) => i.asnName).filter(Boolean);
  const cdn = detectCdn(headers, dns.cname, asnNames, { behindCloudflare });

  const screenshotPublic = { ...screenshot };
  delete screenshotPublic._requests;
  delete screenshotPublic.runtimeLibraries;
  delete screenshotPublic._cookies;
  delete screenshotPublic._hiddenElements;
  delete screenshotPublic._responses;
  delete screenshotPublic._connections;
  delete screenshotPublic._certificates;
  delete screenshotPublic._domResources;
  delete screenshotPublic._html;
  delete screenshotPublic._title;
  delete screenshotPublic._mainStatus;
  delete screenshotPublic._mainHeaders;

  const report = {
    scanType: 'url',
    input: { raw: rawTarget.length > 300 ? `${rawTarget.substring(0, 300)}…` : rawTarget, encoding: decoded.encoding, url: target.href },
    target: { url: target.href, scheme: target.protocol.replace(':', ''), hostname, port: target.port || (target.protocol === 'https:' ? '443' : '80'), registrableDomain },
    summary: {
      finalUrl,
      statusCode: finalResponse?.status ?? null,
      title: null,
      contentType: headers.get('content-type'),
      bodyBytesScanned: body.bytes,
      bodyTruncated: body.truncated,
      fetchError: finalResponse ? null : redirects.error
    },
    redirects: {
      count: Math.max(0, redirects.chain.length - 1),
      chain: redirects.chain,
      crossDomain: redirects.chain.some((h) => h.crossDomain),
      httpsDowngrade: redirects.chain.some((h) => h.httpsDowngrade),
      error: redirects.error
    },
    http: {
      versions: { 'http/1.1': finalResponse ? true : null, h2: http2, h3: http3 },
      quic,
      evidence: httpVersionEvidence,
      httpsEnforcement,
      headers: pickHeaders(headers, { behindCloudflare }),
      securityHeaders: finalResponse ? analyzeSecurityHeaders(headers, finalIsHttps) : []
    },
    cookies: cookieReport,
    offDomain,
    cms,
    affiliate: analyzeAffiliate({
      redirectChain: redirects.chain,
      requests: screenshot.success ? screenshot._requests : [],
      hiddenElements: screenshot.success ? screenshot._hiddenElements : [],
      cookieItems: cookieReport.items,
      targetDomain: registrableDomain || hostname,
      browserInspected: !!screenshot.success
    }),
    tls,
    domain: { name: registrableDomain, registration, dns },
    blocklists,
    network: { ips: ipIntel, cdn },
    technologies,
    content: pageIsHtml ? analyzeContent(pageHtml, finalUrl) : { title: null, scripts: { total: 0, external: 0, withoutSri: [] }, mixedContent: [], insecureForms: [], thirdPartyScriptHosts: [] },
    securityTxt,
    screenshot: screenshotPublic
  };
  report.summary.title = report.content.title;
  report.scanBlocked = scanBlocked;
  report.summary.scanBlocked = scanBlocked.blocked;
  if (screenshot.thirdPartyHosts) report.content.renderedThirdPartyHosts = screenshot.thirdPartyHosts;

  report.findings = buildFindings(report);
  const score = scoreFindings(report.findings);
  report.summary.securityScore = score.securityScore;
  report.summary.riskLevel = score.riskLevel;
  if (scanBlocked.blocked && scanBlocked.scope === 'both') {
    // Every page-level check saw the block page, so a score would describe the WAF, not the site
    report.summary.securityScore = null;
    report.summary.riskLevel = 'unknown';
    report.summary.scoreNote = 'Not scored: the site blocked both the scanner and the browser.';
  }
  report.summary.findingCounts = score.counts;

  report.aiAssessment = options.enableAI
    ? await runAiAssessment(options.env, options.aiModel, report)
    : { success: false, error: 'AI analysis disabled', analysis: null };

  report.summary.durationMs = Date.now() - started;
  return { status: 200, body: report };
}

// Exported for unit testing
export const _internal = {
  identifyAssetUrl,
  parseServerSoftware,
  matchVulnerabilities,
  analyzeSecurityHeaders,
  analyzeContent,
  detectCdn,
  pickHeaders,
  compareVersions,
  parseServerHello,
  buildFindings,
  scoreFindings,
  fingerprintTechnologies,
  probeTls,
  resolvePostQuantum,
  describeBrowserTls,
  describeQuic,
  parseBrowserCertificates,
  matchAffiliate,
  summarizeBlock,
  analyzeCms,
  keywordMatches,
  detectCmsVersion,
  checkCmsSupport,
  analyzeOffDomain,
  identifyScriptBanner,
  analyzeAffiliate,
  detectHiddenElements,
  followRedirects,
  collectDns,
  lookupRdap,
  lookupWhois
};
