import assert from 'node:assert/strict';
import test from 'node:test';
import { openStore } from '../store.mjs';
import { bucketSize, createTrends } from '../trends.mjs';

const hour = 3_600_000;
const day = 86_400_000;
const event = (peer, kind, action) => ({
  source: peer, destination: '192.168.1.10', peer, protocol: 'TCP', port: 22, kind, label: null, action, direction: 'inbound',
});

test('bucket sizes follow the period', () => {
  assert.equal(bucketSize(900_000), 60_000);
  assert.equal(bucketSize(hour), 300_000);
  assert.equal(bucketSize(day), hour);
  assert.equal(bucketSize(7 * day), day);
});

test('compares a week with the week before, per day and per country', () => {
  const store = openStore(':memory:');
  // Wednesday 10 Dec 2025 12:00 UTC; the viewer is in Sweden (UTC+1).
  const now = Date.UTC(2025, 11, 10, 12);
  const save = (row, ts, country, lon, lat, hits = 1) => store.save({ ...row, hits }, ts, { country, lon, lat });
  // Previous week: 4 blocked from CN.
  save(event('203.0.113.5', 'firewall', 'blocked'), now - 9 * day, 'CN', 116, 40, 4);
  // This week: 6 blocked from CN (the same address) and 2 IPS alerts from a new address in RU.
  save(event('203.0.113.5', 'firewall', 'blocked'), now - 2 * day, 'CN', 116, 40, 6);
  save(event('198.51.100.7', 'ips', 'allowed'), now - hour, 'RU', 37, 55);
  save(event('198.51.100.7', 'ips', 'allowed'), now - 2 * hour, 'RU', 39, 57);
  // Not hostile: traffic flows and allowed firewall rows.
  save(event('192.0.2.8', 'flow', 'unknown'), now - hour, 'SE', 18, 59, 50);
  save(event('192.0.2.9', 'firewall', 'allowed'), now - hour, 'SE', 18, 59);
  // Oldest stored row, so the whole previous week is covered.
  save(event('192.0.2.8', 'flow', 'unknown'), now - 20 * day, 'SE', 18, 59);
  store.flush();

  const result = createTrends(store.database, { retentionDays: 30 }).trends(7 * day, { now, offset: 60 });
  assert.equal(result.comparable, true);
  assert.equal(result.bucket, day);
  assert.deepEqual({ ...result.current }, { hits: 8, ips: 2, blocked: 6, addresses: 2, countries: 2, newAddresses: 1 });
  assert.deepEqual({ ...result.previous }, { hits: 4, ips: 0, blocked: 4, addresses: 1, countries: 1 });

  assert.equal(result.timeline.length, 7);
  // Local midnight in Sweden is 23:00 UTC the day before.
  assert.equal(result.timeline.at(-1).start, Date.UTC(2025, 11, 9, 23));
  assert.equal(result.timeline.reduce((sum, row) => sum + row.hits, 0), 8);
  assert.deepEqual([result.timeline.at(-1).hits, result.timeline.at(-1).ips], [2, 2]);
  assert.equal(result.timeline.reduce((sum, row) => sum + row.previous, 0), 4);
  assert.equal(result.timeline[result.timeline.length - 3].previous, 4, 'the same weekday a week earlier');

  assert.deepEqual(result.countries.map(row => [row.country, row.hits, row.previous, row.addresses]), [['CN', 6, 4, 1], ['RU', 2, 0, 1]]);
  assert.equal(result.countries[1].lat, 56, 'the country point is the average position');
  store.close();
});

test('no comparison when the previous period is not stored', () => {
  const store = openStore(':memory:');
  const now = Date.UTC(2025, 11, 10, 12);
  store.save(event('203.0.113.5', 'firewall', 'blocked'), now - hour, { country: 'CN', lon: 116, lat: 40 });
  store.flush();
  const trends = createTrends(store.database, { retentionDays: 30 });
  // History only started an hour ago.
  const day1 = trends.trends(day, { now });
  assert.equal(day1.comparable, false);
  assert.equal(day1.previous, null);
  assert.ok(day1.timeline.every(row => row.previous === null));
  assert.equal(day1.countries[0].previous, null);
  assert.equal(day1.timeline.length, 24);
  // 30 days back against 30 more is beyond 30 days of retention.
  assert.equal(trends.trends(30 * day, { now }).comparable, false);
  store.close();
});
