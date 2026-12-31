import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { readFlowRow, unifiClients, unifiPoller } from '../unifi-api.mjs';

const row = (id, count, extra = {}) => ({
  id, time: 1_765_000_000_000, action: 'blocked', direction: 'incoming', protocol: 'TCP', count, risk: 'high',
  source: { ip: '203.0.113.9', port: 51234 }, destination: { ip: '192.168.1.20', port: 22 },
  policies: [{ type: 'FIREWALL', name: 'Block External' }], ...extra,
});

test('reads blocked flow rows and skips allowed ones', () => {
  const flow = readFlowRow(row('a', 4));
  assert.equal(flow.hits, 4);
  assert.equal(flow.time, 1_765_000_000_000);
  assert.deepEqual(flow.event, {
    source: '203.0.113.9', destination: '192.168.1.20', protocol: 'TCP', port: 22, sourcePort: 51234, kind: 'firewall',
    action: 'blocked', label: 'Block External (risk high)', directionHint: 'inbound', cef: true,
  });
  assert.equal(readFlowRow(row('b', 1, { action: 'allowed' })), null);
  assert.equal(readFlowRow(row('c', 1, { time: 1_765_000_000, policies: [{ type: 'IPS' }] })).event.kind, 'ips');
  assert.equal(readFlowRow(row('c', 1, { time: 1_765_000_000 })).time, 1_765_000_000_000);
});

test('polls with the API key and only adds new hits', async () => {
  const requests = [];
  let rows = [row('a', 3), row('b', 1, { action: 'allowed' })];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', chunk => body += chunk);
    request.on('end', () => {
      requests.push({ url: request.url, key: request.headers['x-api-key'], body: JSON.parse(body) });
      response.end(JSON.stringify({ data: rows, has_next: false }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const saved = [];
  const poller = unifiPoller({
    url: 'http://127.0.0.1:' + server.address().port, apiKey: 'secret', site: 'default', backfillMs: 3_600_000,
    onEvent: (event, time, hits) => saved.push({ source: event.source, time, hits }) > 0,
  });
  try {
    await poller.poll(1_765_000_100_000);
    assert.equal(requests[0].url, '/proxy/network/v2/api/site/default/traffic-flows');
    assert.equal(requests[0].key, 'secret');
    assert.deepEqual(requests[0].body.action, ['blocked']);
    assert.equal(requests[0].body.timestampTo, 1_765_000_100_000);
    assert.deepEqual(saved, [{ source: '203.0.113.9', time: 1_765_000_000_000, hits: 3 }]);

    rows = [row('a', 5)];
    await poller.poll(1_765_000_160_000);
    assert.equal(requests[1].body.timestampFrom, 1_765_000_100_000 - 30 * 60_000);
    assert.deepEqual(saved[1], { source: '203.0.113.9', time: 1_765_000_160_000, hits: 2 });
    await poller.poll(1_765_000_220_000);
    assert.equal(saved.length, 2);
    assert.equal(poller.status.blocked, 5);
    assert.equal(poller.status.lastError, null);
  } finally {
    server.close();
  }
});

test('reports a refused key without throwing', async () => {
  const server = createServer((request, response) => {
    request.resume();
    request.on('end', () => { response.statusCode = 401; response.end('{}'); });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const poller = unifiPoller({ url: 'http://127.0.0.1:' + server.address().port, apiKey: 'bad', onEvent: () => true });
  try {
    const status = await poller.poll();
    assert.match(status.lastError, /API-nyckeln/);
  } finally {
    server.close();
  }
});

test('guesses the direction when UniFi leaves it out', () => {
  const flow = readFlowRow(row('d', 1, { direction: undefined, source: { ip: '45.33.32.156' }, destination: { ip: '81.0.0.1' } }));
  assert.equal(flow.event.directionHint, 'inbound');
});

test('splits a full time window until every blocked flow is fetched', async () => {
  // 120 flows spread over an hour; the fake controller ignores paging and returns at most 50 rows, newest first.
  const all = Array.from({ length: 120 }, (_, i) => row('f' + i, 1, { time: 1_765_000_000_000 + i * 30_000 }));
  let requests = 0;
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', chunk => body += chunk);
    request.on('end', () => {
      requests++;
      const { timestampFrom, timestampTo } = JSON.parse(body);
      const hit = all.filter(flow => flow.time >= timestampFrom && flow.time <= timestampTo).reverse().slice(0, 50);
      response.end(JSON.stringify({ data: hit }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const ids = new Set();
  const seen = new Map();
  const poller = unifiPoller({
    url: 'http://127.0.0.1:' + server.address().port, apiKey: 'k', backfillMs: 3_600_000, chunkMs: 3_600_000,
    seen: { get: id => seen.get(id), set: (id, hits) => seen.set(id, hits) },
    onEvent: event => ids.add(event.source + seen.size) || true,
  });
  try {
    const status = await poller.poll(1_765_000_000_000 + 3_600_000);
    assert.equal(status.lastError, null);
    assert.equal(seen.size, 120);
    assert.equal(status.blocked, 120);
    assert.ok(status.splits > 0);
    assert.ok(requests < 40);
  } finally {
    server.close();
  }
});

test('labels IPS rows with the signature', () => {
  const flow = readFlowRow(row('s', 1, {
    policies: [{ internal_type: 'SIGNATURE', name: 'CINS Army Reputation List', type: 'INTRUSION_PREVENTION' }],
    ips: { signature: 'ET CINS Active Threat Intelligence Poor Reputation IP group 254' },
  }));
  assert.equal(flow.event.kind, 'ips');
  assert.equal(flow.event.label, 'ET CINS Active Threat Intelligence Poor Reputation IP group 254');
});

test('fetches the whole backfill window newest first, a few chunks per poll', async () => {
  const hour = 3_600_000;
  const now = 1_765_000_000_000;
  const windows = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', chunk => body += chunk);
    request.on('end', () => {
      const { timestampFrom, timestampTo } = JSON.parse(body);
      windows.push([timestampFrom, timestampTo]);
      const old = timestampFrom <= now - 29.5 * 24 * hour && timestampTo >= now - 29.5 * 24 * hour;
      response.end(JSON.stringify({ data: old ? [row('old', 2, { time: now - 29.5 * 24 * hour })] : [] }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const saved = [];
  const poller = unifiPoller({
    url: 'http://127.0.0.1:' + server.address().port, apiKey: 'k', backfillMs: 30 * 24 * hour,
    chunkMs: 6 * hour, backfillChunks: 4, onEvent: (event, time, hits) => saved.push({ time, hits }) > 0,
  });
  try {
    let status = await poller.poll(now);
    // The newest six hours, then four older chunks.
    assert.equal(windows.length, 5);
    assert.deepEqual(windows[0], [now - 6 * hour, now]);
    assert.deepEqual(windows[1], [now - 12 * hour, now - 6 * hour]);
    assert.equal(status.backfill.done, false);
    for (let minute = 1; minute < 40 && !status.backfill.done; minute++) status = await poller.poll(now + minute * 60_000);
    assert.equal(status.backfill.done, true);
    assert.equal(status.backfill.target, now - 30 * 24 * hour);
    assert.deepEqual(saved, [{ time: now - 29.5 * 24 * hour, hits: 2 }]);
    // Every hour of the 30 days was asked for exactly once by the backfill.
    const history = windows.filter(([from, to]) => to <= now).sort((a, b) => a[0] - b[0]);
    assert.equal(history[0][0], now - 30 * 24 * hour);
    for (let i = 1; i < history.length; i++) assert.equal(history[i][0], history[i - 1][1]);
    const before = windows.length;
    await poller.poll(now + 3_600_000);
    assert.equal(windows.length, before + 1);
  } finally {
    server.close();
  }
});

test('reads client names from every UniFi client list that answers', async () => {
  const server = createServer((request, response) => {
    const send = value => response.end(JSON.stringify(value));
    if (request.url === '/proxy/network/integration/v1/sites') {
      return send({ data: [{ id: 'abc', internalReference: 'default', name: 'Default' }], totalCount: 1 });
    }
    if (request.url.startsWith('/proxy/network/integration/v1/sites/abc/clients')) {
      return send({ offset: 0, limit: 200, count: 2, totalCount: 2, data: [
        { type: 'WIRED', name: 'NAS', ipAddress: '192.168.1.9', macAddress: 'aa' },
        { type: 'WIRELESS', name: 'Johans telefon', ipAddress: '192.168.1.31', macAddress: 'bb' },
        // A client without an alias is named by its MAC address; it must not hide the alias from the classic list.
        { type: 'WIRED', name: 'AC:DE:48:00:11:22', ipAddress: '192.168.1.50', macAddress: 'AC:DE:48:00:11:22' },
      ] });
    }
    if (request.url === '/proxy/network/api/s/default/rest/user') {
      return send({ meta: { rc: 'ok' }, data: [
        { mac: 'cc', name: 'Skrivare', last_ip: '192.168.1.50' },
        { mac: 'bb', hostname: 'android-123', last_ip: '192.168.1.31' },
        { mac: 'dd', hostname: 'Gammal', last_ip: '192.168.1.9' },
        { mac: 'ee', name: 'ac-de-48-00-11-33', hostname: 'Kamera', last_ip: '192.168.1.60' },
      ] });
    }
    response.statusCode = 404;
    response.end('{}');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const names = new Map();
  const clients = unifiClients({
    url: 'http://127.0.0.1:' + server.address().port, apiKey: 'k', onName: (ip, name) => names.set(ip, name),
  });
  try {
    const status = await clients.poll();
    assert.equal(status.lastError, null);
    assert.equal(status.sources.active.ok, false);
    assert.equal(status.sources.integration.named, 2);
    assert.deepEqual(Object.fromEntries(names), {
      '192.168.1.9': 'NAS', '192.168.1.31': 'Johans telefon', '192.168.1.50': 'Skrivare', '192.168.1.60': 'Kamera',
    });
  } finally {
    server.close();
  }
});

test('looks back again for flows the controller lists late, without counting them twice', async () => {
  const now = 1_765_000_000_000;
  let rows = [];
  const windows = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', chunk => body += chunk);
    request.on('end', () => {
      const { timestampFrom, timestampTo } = JSON.parse(body);
      windows.push([timestampFrom, timestampTo]);
      response.end(JSON.stringify({ data: rows.filter(item => item.time >= timestampFrom && item.time < timestampTo) }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const poller = unifiPoller({
    url: 'http://127.0.0.1:' + server.address().port, apiKey: 'k', backfillMs: 3_600_000, onEvent: () => true,
  });
  try {
    let status = await poller.poll(now);
    assert.equal(status.lastNew, 0);
    // A block from ten minutes before the last poll shows up only now.
    rows = [row('late', 3, { time: now - 10 * 60_000 })];
    status = await poller.poll(now + 60_000);
    assert.equal(status.lastNew, 3);
    status = await poller.poll(now + 120_000);
    assert.equal(status.lastNew, 0);
    assert.equal(status.lastKnown, 1);
    assert.equal(status.blocked, 3);
  } finally {
    server.close();
  }
});
