// Matching an IP address to the AWS, Azure, Google and Oracle range lists
import assert from 'node:assert/strict';
import { afterEach, describe, mock, test } from 'node:test';
import { loadWorker, silenceLogs } from './load-worker.mjs';

silenceLogs(mock);
const { isIpInRange, searchCloudManifests } = await loadWorker(['isIpInRange', 'searchCloudManifests']);

describe('Worker IP ranges', () => {
  for (const [ip, cidr, expected] of [
    ['192.168.1.255', '192.168.1.0/24', true], ['192.168.2.0', '192.168.1.0/24', false],
    ['3.5.143.255', '3.5.140.0/22', true], ['3.5.144.0', '3.5.140.0/22', false],
    ['255.255.255.255', '255.255.255.255/32', true], ['1.2.3.4', '1.2.3.5/32', false],
    ['8.8.8.8', '0.0.0.0/0', true],
    ['2600:1f69:7400::1', '2600:1f69:7400::/40', true], ['2600:1f69:7500::1', '2600:1f69:7400::/40', false],
    ['2603:1030:100::1', '2603:1030:100::/47', true], ['2603:1030:102::1', '2603:1030:100::/47', false],
    ['8.8.8.8', '2001:db8::/32', false], ['2001:db8::1', '8.8.8.0/24', false],
    ['8.8.8.8', '8.8.8.0', false], ['8.8.8.8', '8.8.8.0/33', false], ['8.8.8.8', '8.8.8.0/x', false],
    ['8.8.8.300', '8.8.8.0/24', false]
  ]) {
    test(`${ip} in ${cidr} is ${expected}`, () => assert.equal(isIpInRange(ip, cidr), expected));
  }
});

describe('Cloud provider lookup', () => {
  const lists = {
    aws: {
      prefixes: [{ ip_prefix: '3.5.140.0/22', region: 'ap-northeast-2', service: 'AMAZON', network_border_group: 'ap-northeast-2' }],
      ipv6_prefixes: [{ ipv6_prefix: '2600:1f69:7400::/40', region: 'us-east-1', service: 'EC2', network_border_group: 'us-east-1' }]
    },
    azure: { values: [{ name: 'Storage', properties: { region: 'westeurope', systemService: 'AzureStorage', platform: 'Azure', addressPrefixes: ['13.64.0.0/11', '2603:1030:100::/47'] } }, { name: 'NoRanges' }] },
    gcp: { prefixes: [{ ipv4Prefix: '34.80.0.0/15', scope: 'asia-east1', service: 'Google Cloud' }, { ipv6Prefix: '2600:1900:8000::/44', scope: 'us-central1', service: 'Google Cloud' }] },
    oracle: { regions: [{ region: 'us-phoenix-1', cidrs: [{ cidr: '129.146.0.0/21', tags: ['OCI', 'OSN'] }], ipv6_cidrs: [{ cidr: '2603:c020::/36', tags: ['OCI'] }] }] }
  };
  const serve = (data = lists) => mock.method(globalThis, 'fetch', async (url) => {
    const list = data[/([a-z]+)\.json$/.exec(url)[1]];
    return list ? Response.json(list) : new Response('', { status: 404 });
  });
  afterEach(() => globalThis.fetch.mock?.restore());

  for (const [ip, provider, region, service] of [
    ['3.5.140.1', 'AWS', 'ap-northeast-2', 'AMAZON'], ['2600:1f69:7400::1', 'AWS', 'us-east-1', 'EC2'],
    ['13.64.0.10', 'Azure', 'westeurope', 'AzureStorage'], ['2603:1030:100::1', 'Azure', 'westeurope', 'AzureStorage'],
    ['34.80.0.1', 'GCP', 'asia-east1', 'Google Cloud'], ['2600:1900:8000::1', 'GCP', 'us-central1', 'Google Cloud'],
    ['129.146.0.1', 'Oracle', 'us-phoenix-1', 'OCI, OSN'], ['2603:c020::1', 'Oracle', 'us-phoenix-1', 'OCI']
  ]) {
    test(`${ip} is ${provider}`, async () => {
      serve();
      const result = await searchCloudManifests(ip, 'all', {});
      assert.deepEqual(result.summary, { totalMatches: 1, providers: 1, matchedProviders: [provider] });
      const match = result[provider.toLowerCase()][0];
      assert.equal(match.region, region);
      assert.equal(match.service, service);
    });
  }

  test('address outside every range', async () => {
    serve();
    assert.equal((await searchCloudManifests('8.8.8.8', 'all', {})).summary.totalMatches, 0);
  });
  test('only the chosen provider is searched', async () => {
    const fetchMock = serve();
    assert.equal((await searchCloudManifests('3.5.140.1', 'Azure', {})).summary.totalMatches, 0);
    assert.equal(fetchMock.mock.callCount(), 1);
  });
  test('one missing list does not stop the others', async () => {
    serve({ ...lists, azure: undefined });
    assert.deepEqual((await searchCloudManifests('3.5.140.1', 'all', {})).summary.matchedProviders, ['AWS']);
  });
  test('unknown provider', async () => {
    const fetchMock = serve();
    assert.match((await searchCloudManifests('3.5.140.1', 'nope', {})).error, /Invalid provider/);
    assert.equal(fetchMock.mock.callCount(), 0);
  });
});
