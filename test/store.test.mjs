import assert from 'node:assert/strict';
import test from 'node:test';
import { openStore } from '../store.mjs';

const hour = 3_600_000;
const flow = (peer, port = 443) => ({
  source: '192.168.1.10', destination: peer, peer, protocol: 'TCP', port,
  kind: 'flow', label: null, action: 'unknown', direction: 'outbound',
});
const rows = database => database.prepare('SELECT ts, peer, port, kind, hits FROM events ORDER BY ts, peer, port').all()
  .map(row => ({ ...row }));

test('batches saves and writes them in one flush', () => {
  const store = openStore(':memory:', { batchSize: 3, flushMs: 60_000 });
  const count = () => store.database.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  store.save(flow('8.8.8.8'), 1000);
  store.save(flow('8.8.4.4'), 1001);
  assert.equal(count(), 0);
  store.save(flow('1.1.1.1'), 1002);
  assert.equal(count(), 3);
  store.save(flow('9.9.9.9'), 1003);
  assert.equal(store.flush(), 1);
  assert.equal(count(), 4);
  store.close();
});

test('folds old flows into hourly rows and keeps recent flows and other events intact', () => {
  const now = 100 * hour + 1234;
  const store = openStore(':memory:', { flowDetailHours: 24, retentionDays: 30 });
  const old = 50 * hour;
  for (let i = 0; i < 5; i++) store.save(flow('8.8.8.8'), old + 10 + i);
  store.save(flow('8.8.8.8', 53), old + 20);
  store.save(flow('8.8.8.8'), old + hour + 5);
  store.save({ ...flow('8.8.8.8'), kind: 'firewall', action: 'blocked', direction: 'inbound' }, old + 30);
  store.save(flow('1.1.1.1'), now - 1000);
  store.save(flow('1.1.1.1'), now - 2000);
  store.save(flow('4.4.4.4'), now - 40 * 86_400_000);

  assert.deepEqual(store.compact(now), { removed: 1, folded: 7 });
  assert.deepEqual(rows(store.database), [
    { ts: old, peer: '8.8.8.8', port: 53, kind: 'flow', hits: 1 },
    { ts: old, peer: '8.8.8.8', port: 443, kind: 'flow', hits: 5 },
    { ts: old + 30, peer: '8.8.8.8', port: 443, kind: 'firewall', hits: 1 },
    { ts: old + hour, peer: '8.8.8.8', port: 443, kind: 'flow', hits: 1 },
    { ts: now - 2000, peer: '1.1.1.1', port: 443, kind: 'flow', hits: 1 },
    { ts: now - 1000, peer: '1.1.1.1', port: 443, kind: 'flow', hits: 1 },
  ]);
  const total = () => store.database.prepare('SELECT SUM(hits) AS n FROM events').get().n;
  assert.equal(total(), 10);
  assert.deepEqual(store.compact(now + hour), { removed: 0, folded: 0 });
  assert.equal(total(), 10);
  store.close();
});
