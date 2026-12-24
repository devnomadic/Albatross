/**
 * Domain reputation check against HaGeZi's DNS blocklists
 * (https://github.com/hagezi/dns-blocklists, GPL-3.0).
 *
 * Uses the "Wildcard Domains" format (`wildcard/<list>-onlydomains.txt`): one domain per line,
 * `#` comment/header lines, and every entry also covers all of its subdomains. A host is
 * therefore listed when it, or any parent domain of it, appears in a list.
 *
 * Lists are downloaded once per isolate (and cached at the Cloudflare edge), parsed into Sets
 * and refreshed every few hours. HaGeZi rebuilds them daily.
 */

export const HAGEZI_LISTS = [
  {
    id: 'tif.medium',
    name: 'Threat Intelligence Feeds',
    category: 'threat',
    description: 'Malware, phishing, scam, cryptojacking and command-and-control domains'
  },
  {
    id: 'fake',
    name: 'Fake',
    category: 'fake',
    description: 'Fake shops, fake streaming sites, rip-offs, scams and subscription traps'
  },
  {
    id: 'popupads',
    name: 'Pop-Up Ads',
    category: 'popup',
    description: 'Malicious and annoying pop-up advertising domains'
  }
];

const LIST_SOURCES = [
  'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/',
  'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/'
];
export const HAGEZI_HOMEPAGE = 'https://github.com/hagezi/dns-blocklists';
const REFRESH_SECONDS = 6 * 3600;
const RETRY_AFTER_FAILURE_SECONDS = 300;
const DOWNLOAD_TIMEOUT_MS = 15_000;
const MAX_LIST_BYTES = 32 * 1024 * 1024;
const MAX_HOSTS = 400;
const DOMAIN_LINE = /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+$/;

const listCache = new Map(); // per isolate: id -> { loadedAt, failedAt, data, pending }

/**
 * Memory-compact, read-only domain set: the sorted, de-duplicated domains joined into one string
 * plus a Uint32Array of start offsets, searched with binary search. Several hundred thousand
 * domains cost roughly their text size, where a Set of strings costs several times more (which
 * matters inside a 128 MB Worker isolate).
 */
export class CompactDomainSet {
  constructor(domains) {
    // Must be the same plain < order that has() searches with. localeCompare orders differently and would miss entries.
    const sorted = [...new Set(domains)].sort((a, b) => (a < b ? -1 : 1));
    this.blob = sorted.join('\n');
    this.offsets = new Uint32Array(sorted.length + 1);
    let pos = 0;
    for (let i = 0; i < sorted.length; i++) {
      this.offsets[i] = pos;
      pos += sorted[i].length + 1;
    }
    this.offsets[sorted.length] = pos;
    this.size = sorted.length;
  }

  has(domain) {
    let lo = 0;
    let hi = this.size - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const entry = this.blob.slice(this.offsets[mid], this.offsets[mid + 1] - 1);
      if (entry === domain) return true;
      if (entry < domain) lo = mid + 1;
      else hi = mid - 1;
    }
    return false;
  }
}

/**
 * Parses a HaGeZi wildcard-domains file into a CompactDomainSet plus its header metadata.
 * Tolerates the asterisk wildcard format (`*.example.com`) as well.
 */
export function parseWildcardDomains(text) {
  const domains = [];
  const meta = { version: null, lastModified: null, declaredEntries: null };
  for (const raw of text.split('\n')) {
    const line = raw.trim().toLowerCase();
    if (!line) continue;
    if (line.startsWith('#') || line.startsWith('!')) {
      const m = /^[#!]\s*(version|last modified|number of entries):(.+)$/i.exec(raw.trim());
      if (m) {
        const key = m[1].toLowerCase();
        if (key === 'version') meta.version = m[2].trim();
        else if (key === 'last modified') meta.lastModified = m[2].trim();
        else meta.declaredEntries = Number.parseInt(m[2], 10) || null;
      }
      continue;
    }
    const domain = line.replace(/^\*\./, '').replace(/\.$/, '');
    if (DOMAIN_LINE.test(domain)) domains.push(domain);
  }
  return { domains: new CompactDomainSet(domains), meta };
}

/** The host itself and each parent domain with at least two labels, most specific first. */
export function candidateDomains(host) {
  const clean = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!clean || clean.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return [];
  const labels = clean.split('.');
  const out = [];
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join('.'));
  return out;
}

async function downloadList(id) {
  let lastError = null;
  for (const base of LIST_SOURCES) {
    const url = `${base}${id}-onlydomains.txt`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), DOWNLOAD_TIMEOUT_MS);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { Accept: 'text/plain' },
        cf: { cacheTtl: REFRESH_SECONDS, cacheEverything: true }
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
      const length = Number.parseInt(res.headers.get('content-length') || '0', 10);
      if (length > MAX_LIST_BYTES) throw new Error(`list is too large (${length} bytes)`);
      const text = await res.text();
      if (text.length > MAX_LIST_BYTES) throw new Error(`list is too large (${text.length} bytes)`);
      const parsed = parseWildcardDomains(text);
      if (parsed.domains.size === 0) throw new Error('list contained no domains');
      return { ...parsed, source: url };
    } catch (err) {
      lastError = err.name === 'AbortError' ? new Error(`timed out after ${DOWNLOAD_TIMEOUT_MS / 1000}s`) : err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error('download failed');
}

/**
 * Returns a loaded list, refreshing it when stale. A failed refresh keeps serving the previous
 * copy; concurrent callers in the same isolate share one download.
 */
async function getList(id, now = Date.now()) {
  const entry = listCache.get(id) || {};
  const fresh = entry.data && now - entry.loadedAt < REFRESH_SECONDS * 1000;
  const recentlyFailed = entry.failedAt && now - entry.failedAt < RETRY_AFTER_FAILURE_SECONDS * 1000;
  if (fresh || (entry.data && recentlyFailed)) return entry.data;
  if (recentlyFailed) throw entry.error;
  if (!entry.pending) {
    entry.pending = downloadList(id)
      .then((data) => {
        Object.assign(entry, { data, loadedAt: Date.now(), failedAt: null, error: null });
        return data;
      })
      .catch((err) => {
        Object.assign(entry, { failedAt: Date.now(), error: err });
        if (entry.data) return entry.data;
        throw err;
      })
      .finally(() => { entry.pending = null; });
    listCache.set(id, entry);
  }
  return entry.pending;
}

/**
 * Starts loading every list. Never rejects: each list resolves to { list, data } or { list, error }.
 * Call this early so the downloads overlap with the rest of the scan.
 */
export function loadBlocklists(lists = HAGEZI_LISTS) {
  return Promise.all(lists.map((list) =>
    getList(list.id).then((data) => ({ list, data }), (error) => ({ list, error }))
  ));
}

/**
 * Checks hosts against the loaded lists.
 *
 * @param {Promise|Array} loaded - result of loadBlocklists()
 * @param {Array<{host: string, role: 'target'|'redirect'|'resource'}>} hosts
 */
export async function checkDomainBlocklists(loaded, hosts) {
  const results = await loaded;
  const unique = new Map();
  for (const h of hosts) {
    const host = String(h.host || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!host || unique.has(host)) continue;
    unique.set(host, h.role);
    if (unique.size >= MAX_HOSTS) break;
  }

  const matches = [];
  for (const [host, role] of unique) {
    const candidates = candidateDomains(host);
    for (const { list, data } of results) {
      if (!data) continue;
      const matched = candidates.find((c) => data.domains.has(c));
      if (matched) {
        matches.push({ host, matchedDomain: matched, role, listId: list.id, listName: list.name, category: list.category });
      }
    }
  }

  const loadedLists = results.filter((r) => r.data);
  const roleRank = { target: 0, redirect: 1, resource: 2 };
  matches.sort((a, b) => (roleRank[a.role] - roleRank[b.role]) || a.host.localeCompare(b.host));

  return {
    source: 'HaGeZi DNS Blocklists',
    homepage: HAGEZI_HOMEPAGE,
    license: 'GPL-3.0',
    checked: loadedLists.length > 0,
    checkedHosts: unique.size,
    lists: results.map(({ list, data, error }) => ({
      id: list.id,
      name: list.name,
      category: list.category,
      description: list.description,
      entries: data ? data.domains.size : null,
      version: data?.meta.version ?? null,
      lastModified: data?.meta.lastModified ?? null,
      error: error ? error.message : null
    })),
    listed: matches.some((m) => m.role !== 'resource'),
    matches,
    error: loadedLists.length ? null : 'No blocklist could be downloaded'
  };
}

// Exported for unit testing
export const _blocklistInternal = { listCache };
