import { readFileSync, statSync } from 'node:fs';
import { isIP } from 'node:net';

// The home side of a stored row: the client that sent outbound traffic or received inbound traffic.
export const localSide = "CASE direction WHEN 'outbound' THEN source ELSE destination END";

export function cleanName(value) {
  const name = String(value ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80);
  return name && !isIP(name) ? name : null;
}

// Reads "192.168.1.20=Laptop" pairs separated by commas, semicolons or new lines. "#" starts a comment.
// A JSON object {"192.168.1.20": "Laptop"} works too.
export function parseDeviceNames(text = '') {
  const names = new Map();
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) {
    for (const [ip, name] of Object.entries(JSON.parse(trimmed))) {
      if (isIP(ip.trim()) && cleanName(name)) names.set(ip.trim(), cleanName(name));
    }
    return names;
  }
  for (const entry of trimmed.split(/[,;\n]/).map(part => part.replace(/#.*$/, '').trim()).filter(Boolean)) {
    const match = entry.match(/^([\da-fA-F:.]+)\s*(?:=|\s)\s*(.+)$/);
    if (!match || !isIP(match[1]) || !cleanName(match[2])) {
      throw new Error('Ogiltigt enhetsnamn i konfigurationen: ' + entry + ' (skriv IP=namn)');
    }
    names.set(match[1], cleanName(match[2]));
  }
  return names;
}

export function openDevices(database, { names = '', file = null, deviceLimit = 40, countryLimit = 40 } = {}) {
  const configured = parseDeviceNames(names);
  let fileNames = new Map();
  let fileStamp = null;
  let checked = 0;
  // The names file may be edited while the container runs, so look for changes at most every 30 seconds.
  function readFile(now = Date.now()) {
    if (!file || now - checked < 30_000) return;
    checked = now;
    let stamp = null;
    try {
      stamp = statSync(file).mtimeMs;
    } catch {
      fileNames = new Map();
      fileStamp = null;
      return;
    }
    if (stamp === fileStamp) return;
    fileStamp = stamp;
    try {
      fileNames = parseDeviceNames(readFileSync(file, 'utf8'));
    } catch (error) {
      console.error('Enhetsnamn i ' + file + ':', error.message);
    }
  }

  database.exec('CREATE TABLE IF NOT EXISTS device_names (ip TEXT PRIMARY KEY, name TEXT NOT NULL, seen INTEGER NOT NULL)');
  const upsert = database.prepare('INSERT INTO device_names (ip, name, seen) VALUES (?, ?, ?) ' +
    'ON CONFLICT(ip) DO UPDATE SET name = excluded.name, seen = excluded.seen');
  const learned = new Map(database.prepare('SELECT ip, name, seen FROM device_names').all()
    .map(row => [row.ip, { name: row.name, seen: row.seen }]));
  // Names from the UniFi client list rank above names picked out of log lines.
  database.exec('CREATE TABLE IF NOT EXISTS device_names_unifi (ip TEXT PRIMARY KEY, name TEXT NOT NULL, seen INTEGER NOT NULL)');
  const upsertUniFi = database.prepare('INSERT INTO device_names_unifi (ip, name, seen) VALUES (?, ?, ?) ' +
    'ON CONFLICT(ip) DO UPDATE SET name = excluded.name, seen = excluded.seen');
  const fromUniFi = new Map(database.prepare('SELECT ip, name, seen FROM device_names_unifi').all()
    .map(row => [row.ip, { name: row.name, seen: row.seen }]));

  // Remembers a name for a local address: from a log line by default, or from the UniFi client list.
  function remember(ip, value, now = Date.now(), { source = 'log' } = {}) {
    const name = cleanName(value);
    if (!name || !isIP(ip ?? '')) return;
    const [names, write] = source === 'unifi' ? [fromUniFi, upsertUniFi] : [learned, upsert];
    const known = names.get(ip);
    // Avoid a disk write per log line; refresh the timestamp once an hour.
    if (known?.name === name && now - known.seen < 3_600_000) return;
    names.set(ip, { name, seen: now });
    try {
      write.run(ip, name, now);
    } catch (error) {
      console.error('SQLite (enhetsnamn):', error.message);
    }
  }

  // Forgets learned names for addresses that have not been seen since `before`, in memory and on disk.
  // Names from DEVICE_NAMES and devices.txt are never touched.
  const forget = [database.prepare('DELETE FROM device_names WHERE seen < ?'),
    database.prepare('DELETE FROM device_names_unifi WHERE seen < ?')];
  function prune(before) {
    let removed = 0;
    for (const names of [learned, fromUniFi]) {
      for (const [ip, known] of names) if (known.seen < before) names.delete(ip);
    }
    for (const statement of forget) removed += Number(statement.run(before).changes);
    return removed;
  }

  function nameOf(ip) {
    readFile();
    return configured.get(ip) ?? fileNames.get(ip) ?? fromUniFi.get(ip)?.name ?? learned.get(ip)?.name ?? null;
  }

  const scope = "ts >= ? AND (? = 'all' OR action = ?)";
  const perDevice = database.prepare([
    'SELECT ' + localSide + ' AS ip, SUM(hits) AS count,',
    "SUM((action = 'blocked') * hits) AS blocked, SUM((action = 'allowed') * hits) AS allowed,",
    "SUM((action = 'unknown') * hits) AS unknown, COUNT(DISTINCT country) AS countries, MAX(ts) AS last",
    'FROM events WHERE ' + scope + ' GROUP BY ip ORDER BY count DESC, ip LIMIT ' + deviceLimit,
  ].join(' '));
  const perCountry = database.prepare([
    'SELECT ' + localSide + ' AS ip, country, SUM(hits) AS count,',
    "SUM((action = 'blocked') * hits) AS blocked",
    'FROM events WHERE ' + scope + ' AND country IS NOT NULL GROUP BY ip, country ORDER BY ip, count DESC, country',
  ].join(' '));

  function summary(since, action = 'all') {
    const devices = perDevice.all(since, action, action);
    const wanted = new Map(devices.map(device => [device.ip, []]));
    for (const row of perCountry.all(since, action, action)) {
      const list = wanted.get(row.ip);
      if (list && list.length < countryLimit) list.push({ country: row.country, count: row.count, blocked: row.blocked });
    }
    return devices.map(device => ({
      ...device,
      name: nameOf(device.ip),
      countryList: wanted.get(device.ip),
    }));
  }

  return { remember, nameOf, summary, prune };
}
