import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { readFlowRow, unifiPoller } from '../unifi-api.mjs';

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
    source: '203.0.113.9', destination: '192.168.1.20', protocol: 'TCP', port: 22, kind: 'firewall',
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
    url: 'http://127.0.0.1:' + server.address().port, apiKey: 'secret', site: 'default',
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
    assert.equal(requests[1].body.timestampFrom, 1_765_000_100_000 - 120_000);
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

test('falls back to an unfiltered query when the blocked filter returns nothing', async () => {
  const bodies = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', chunk => body += chunk);
    request.on('end', () => {
      const parsed = JSON.parse(body);
      bodies.push(parsed);
      response.end(JSON.stringify({ data: parsed.action.length ? [] : [row('x', 2), row('y', 1, { action: 'allowed' })] }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let hits = 0;
  const poller = unifiPoller({ url: 'http://127.0.0.1:' + server.address().port, apiKey: 'k', onEvent: (e, t, h) => (hits += h) > 0 });
  try {
    const status = await poller.poll();
    assert.equal(bodies.length, 2);
    assert.equal(hits, 2);
    assert.equal(status.lastRows, 2);
    assert.equal(status.blockedRows, 1);
  } finally {
    server.close();
  }
});
