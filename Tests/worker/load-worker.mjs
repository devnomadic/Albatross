// Loads the real cloudflare-worker.template.js in Node so its functions can be tested.
// Only the two Cloudflare-only imports are replaced, and the functions under test are exported.
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = new URL('../../', import.meta.url);

function replaceOnce(source, from, to) {
  if (source.split(from).length !== 2) throw new Error(`Expected exactly one "${from}" in the worker template`);
  return source.replace(from, () => to);
}

export async function loadWorker(functionNames) {
  let source = await readFile(new URL('cloudflare-worker.template.js', root), 'utf8');
  source = replaceOnce(source, "import { connect } from 'cloudflare:sockets';", 'const connect = null;');
  source = replaceOnce(source, "import puppeteer from '@cloudflare/puppeteer';", 'const puppeteer = null;');
  source = replaceOnce(source, "'./worker/url-scanner.js'", JSON.stringify(new URL('worker/url-scanner.js', root).href));
  source += `\nexport { ${functionNames.join(', ')} };\n`;

  const folder = await mkdtemp(join(tmpdir(), 'albatross-worker-'));
  try {
    const file = join(folder, 'worker.mjs');
    await writeFile(file, source);
    return await import(pathToFileURL(file).href);
  } finally {
    await rm(folder, { recursive: true });
  }
}

/** The worker logs a lot; keep it out of the test output */
export function silenceLogs(mock) {
  for (const method of ['log', 'error', 'warn']) mock.method(console, method, () => {});
}
