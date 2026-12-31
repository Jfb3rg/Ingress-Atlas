import { DatabaseSync } from 'node:sqlite';
import { localSide } from './devices.mjs';

const hour = 3_600_000;
const columns = 'ts, source, destination, protocol, port, kind, label, country, city, network, lon, lat, action, direction, peer';
// Rows that differ only in receive time within the same hour are merged into one row with a hit count.
const flowKey = 'source, destination, protocol, port, label, action, direction, peer';

// SQLITE_TOOBIG, SQLITE_CONSTRAINT, SQLITE_MISMATCH and values that cannot be stored at all: the row is wrong, not the disk.
const badRow = error => error.code !== 'ERR_SQLITE_ERROR' || [18, 19, 20].includes(error.errcode & 0xff);

const bytes = value => Number.isSafeInteger(value) && value > 0 ? value : 0;

export function openStore(path, { retentionDays = 30, flowDetailHours = 24, batchSize = 500, flushMs = 1000,
  retryMs = 5000, maxQueue = 50_000 } = {}) {
  const database = new DatabaseSync(path);
  database.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=3000;');
  database.exec([
    'CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL,',
    'destination TEXT, protocol TEXT, port INTEGER, kind TEXT NOT NULL, label TEXT,',
    'country TEXT, city TEXT, network TEXT, lon REAL, lat REAL);',
    'CREATE INDEX IF NOT EXISTS events_ts ON events(ts);',
  ].join(' '));
  const existing = new Set(database.prepare('PRAGMA table_info(events)').all().map(row => row.name));
  const migrations = [
    ['action', "TEXT NOT NULL DEFAULT 'blocked'"],
    ['direction', "TEXT NOT NULL DEFAULT 'inbound'"],
    ['peer', 'TEXT'],
    ['hits', 'INTEGER NOT NULL DEFAULT 1'],
    // Bytes the home device sent (upload) and received (download), from IPFIX byte counters. 0 when unknown.
    ['upload', 'INTEGER NOT NULL DEFAULT 0'],
    ['download', 'INTEGER NOT NULL DEFAULT 0'],
  ];
  const pending = migrations.filter(([column]) => !existing.has(column));
  if (pending.length) {
    database.exec('BEGIN IMMEDIATE; ' + pending.map(([column, definition]) =>
      'ALTER TABLE events ADD COLUMN ' + column + ' ' + definition + ';').join(' ') + ' COMMIT;');
  }
  // Lookups for one address (the detail view) use the same expressions, so SQLite can use these indexes.
  database.exec('CREATE INDEX IF NOT EXISTS events_remote ON events(COALESCE(peer, source), ts);' +
    'CREATE INDEX IF NOT EXISTS events_local ON events((' + localSide + '), ts);');

  const insert = database.prepare('INSERT INTO events (' + columns + ', hits, upload, download) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
  const removeOld = database.prepare('DELETE FROM events WHERE ts < ?');
  // Hourly rows sit exactly on the hour. A raw flow received at that exact millisecond simply stays as it is.
  const detailed = "kind = 'flow' AND ts < ? AND ts % " + hour + ' != 0';
  const rollUp = database.prepare([
    'INSERT INTO events (' + columns + ', hits, upload, download)',
    'SELECT (ts / ' + hour + ') * ' + hour + ', source, destination, protocol, port, kind, label,',
    'MAX(country), MAX(city), MAX(network), MAX(lon), MAX(lat), action, direction, peer, SUM(hits),',
    'SUM(upload), SUM(download)',
    'FROM events WHERE ' + detailed,
    'GROUP BY ts / ' + hour + ', ' + flowKey,
  ].join(' '));
  const removeDetailed = database.prepare('DELETE FROM events WHERE ' + detailed);

  // Rows wait here until they are safely written. A failed write keeps them and is tried again after retryMs.
  const queue = [];
  const status = { dropped: 0, lastError: null };
  let timer = null;
  const schedule = ms => { timer ??= setTimeout(flush, ms).unref(); };
  // SQLite ends the transaction by itself after some errors (a full disk, for example), and then ROLLBACK fails too.
  function rollback() {
    try {
      database.exec('ROLLBACK');
    } catch { /* no transaction left to undo */ }
  }
  function flush() {
    clearTimeout(timer);
    timer = null;
    if (!queue.length) return 0;
    let refused = 0;
    let refusal = null;
    try {
      database.exec('BEGIN');
      for (const row of queue) {
        try {
          insert.run(...row);
        } catch (error) {
          // A row SQLite can never accept is skipped, so it cannot hold up all the others for ever.
          if (!badRow(error)) throw error;
          refused++;
          refusal = error.message;
        }
      }
      database.exec('COMMIT');
    } catch (error) {
      rollback();
      if (status.lastError !== error.message) console.error('SQLite: ' + error.message + '. Händelserna behålls och sparas senare.');
      status.lastError = error.message;
      schedule(retryMs);
      return 0;
    }
    if (refused) console.error('SQLite: ' + refused + ' ogiltiga händelser hoppades över: ' + refusal);
    const written = queue.length - refused;
    queue.length = 0;
    status.dropped += refused;
    status.lastError = null;
    return written;
  }
  function save(event, ts, geo = {}) {
    queue.push([ts, event.source, event.destination ?? null, event.protocol ?? null, event.port ?? null,
      event.kind, event.label ?? null, geo.country ?? null, geo.city ?? null, geo.network ?? null,
      geo.lon ?? null, geo.lat ?? null, event.action, event.direction, event.peer ?? null, event.hits ?? 1,
      bytes(event.upload), bytes(event.download)]);
    // Only a long-lasting failure fills the queue; then the oldest events give way so memory use stays bounded.
    if (queue.length > maxQueue) {
      queue.shift();
      status.dropped++;
    }
    // After a failed write the retry timer decides, so a broken disk is not tried again for every new event.
    if (queue.length >= batchSize && !status.lastError) flush();
    else schedule(flushMs);
  }
  // Deletes expired history and folds flows older than flowDetailHours into hourly rows.
  function compact(now = Date.now()) {
    flush();
    const cutoff = Math.floor((now - flowDetailHours * hour) / hour) * hour;
    database.exec('BEGIN IMMEDIATE');
    try {
      const removed = Number(removeOld.run(now - retentionDays * 86_400_000).changes);
      rollUp.run(cutoff);
      const folded = Number(removeDetailed.run(cutoff).changes);
      database.exec('COMMIT');
      return { removed, folded };
    } catch (error) {
      rollback();
      throw error;
    }
  }
  const pragma = name => Number(Object.values(database.prepare('PRAGMA ' + name).get())[0]);
  // Database file size in bytes, including pages that are free but not yet given back to the disk.
  function size() {
    return pragma('page_count') * pragma('page_size');
  }
  // Keeps the database file small and quick: lets SQLite refresh its query statistics, empties the write-ahead log
  // and rebuilds the file (VACUUM) when at least minFreeRatio of it is free space left behind by deleted rows.
  function tidy({ minFreeRatio = 0.25, minFreeBytes = 1 << 20 } = {}) {
    flush();
    database.exec('PRAGMA optimize');
    const pages = pragma('page_count');
    const free = pragma('freelist_count');
    const freeBytes = free * pragma('page_size');
    const before = size();
    let vacuumed = false;
    if (pages && free / pages >= minFreeRatio && freeBytes >= minFreeBytes) {
      database.exec('VACUUM');
      vacuumed = true;
    }
    database.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    return { vacuumed, freedBytes: vacuumed ? before - size() : 0, bytes: size() };
  }
  function close() {
    flush();
    clearTimeout(timer);
    database.close();
  }
  return { database, save, flush, compact, tidy, size, close, status: () => ({ ...status, queued: queue.length }) };
}
