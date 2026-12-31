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

test('tidy shrinks the database file once many rows are deleted, and leaves a full file alone', async () => {
  const { mkdtempSync, rmSync, statSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const folder = mkdtempSync(join(tmpdir(), 'atlas-store-'));
  try {
    const path = join(folder, 'atlas.sqlite');
    const store = openStore(path, { retentionDays: 1, batchSize: 10_000 });
    const now = Date.now();
    const filler = 'x'.repeat(500);
    for (let i = 0; i < 6000; i++) store.save({ ...flow('8.8.8.8'), kind: 'firewall', label: filler }, now - 2 * 86_400_000);
    for (let i = 0; i < 100; i++) store.save({ ...flow('1.1.1.1'), kind: 'firewall', label: filler }, now);
    store.flush();
    const untouched = store.tidy();
    assert.equal(untouched.vacuumed, false, 'nothing is free yet');
    const full = store.size();
    assert.ok(full > 3_000_000);

    assert.equal(store.compact(now).removed, 6000);
    assert.equal(store.size(), full, 'deleting rows alone does not shrink the file');
    const tidied = store.tidy();
    assert.equal(tidied.vacuumed, true);
    assert.ok(tidied.freedBytes > 2_000_000);
    assert.equal(tidied.bytes, store.size());
    assert.ok(store.size() < full / 4);
    assert.equal(store.database.prepare('SELECT COUNT(*) AS n FROM events').get().n, 100);
    assert.equal(statSync(path + '-wal', { throwIfNoEntry: false })?.size ?? 0, 0, 'the write-ahead log is emptied');
    assert.equal(store.tidy().vacuumed, false, 'a second run has nothing to do');
    store.close();
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});

test('keeps upload and download bytes when flows are folded into hourly rows', () => {
  const now = 100 * hour;
  const store = openStore(':memory:', { flowDetailHours: 24 });
  const old = 50 * hour;
  store.save({ ...flow('8.8.8.8'), upload: 1000, download: 5 }, old + 10);
  store.save({ ...flow('8.8.8.8'), upload: 2000, download: 7 }, old + 20);
  store.save({ ...flow('8.8.8.8'), upload: -4, download: Number.NaN }, old + 30);
  store.save(flow('8.8.8.8'), old + 40);
  store.compact(now);
  const rows = store.database.prepare('SELECT hits, upload, download FROM events').all().map(row => ({ ...row }));
  assert.deepEqual(rows, [{ hits: 4, upload: 3000, download: 12 }]);
  store.close();
});

const stored = store => store.database.prepare('SELECT COUNT(*) AS n FROM events').get().n;
// Makes every insert fail the way a full disk does, until the returned function is called.
function breakWrites(database) {
  const page = database.prepare('PRAGMA page_count').get().page_count;
  database.exec('PRAGMA max_page_count=' + page);
  return () => database.exec('PRAGMA max_page_count=1000000');
}

test('keeps events when a write fails and stores each of them once afterwards', async () => {
  const store = openStore(':memory:', { batchSize: 10_000, flushMs: 60_000, retryMs: 20 });
  const repair = breakWrites(store.database);
  const label = 'x'.repeat(500);
  for (let i = 0; i < 200; i++) store.save({ ...flow('8.8.8.8'), label }, 1000 + i);
  assert.equal(store.flush(), 0);
  assert.equal(stored(store), 0, 'a half-written batch is undone');
  assert.match(store.status().lastError, /full/);
  assert.equal(store.status().queued, 200);

  store.save(flow('1.1.1.1'), 2000);
  repair();
  await new Promise(resolve => setTimeout(resolve, 200));
  assert.equal(stored(store), 201, 'the retry runs by itself');
  assert.deepEqual(store.status(), { dropped: 0, lastError: null, queued: 0 });
  store.close();
});

test('a lasting failure drops the oldest events instead of filling the memory', () => {
  const store = openStore(':memory:', { batchSize: 10_000, flushMs: 60_000, retryMs: 60_000, maxQueue: 100 });
  const repair = breakWrites(store.database);
  const label = 'x'.repeat(1000);
  for (let i = 0; i < 100; i++) store.save({ ...flow('8.8.8.8'), label }, 1000 + i);
  assert.equal(store.flush(), 0);
  for (let i = 100; i < 130; i++) store.save({ ...flow('8.8.8.8'), label }, 1000 + i);
  assert.equal(store.status().queued, 100);
  assert.equal(store.status().dropped, 30);
  repair();
  assert.equal(store.flush(), 100);
  assert.equal(store.database.prepare('SELECT MIN(ts) AS ts FROM events').get().ts, 1030);
  store.close();
});

test('an event SQLite refuses does not hold up the others', () => {
  const store = openStore(':memory:', { flushMs: 60_000 });
  store.save(flow('8.8.8.8'), 1000);
  store.save({ ...flow('8.8.4.4'), kind: null }, 1001);
  store.save({ ...flow('8.8.4.4'), label: {} }, 1002);
  store.save(flow('1.1.1.1'), 1003);
  assert.equal(store.flush(), 2);
  assert.deepEqual(rows(store.database).map(row => row.peer), ['8.8.8.8', '1.1.1.1']);
  assert.deepEqual(store.status(), { dropped: 2, lastError: null, queued: 0 });
  store.close();
});
