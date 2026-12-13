// Details for one address: a device at home or an external IP, over the whole stored history.
// Both lookups use the expression indexes from store.mjs, so one address never scans the whole table.
import { isIP } from 'node:net';
import { localSide } from './devices.mjs';

const remote = 'COALESCE(peer, source)';
const day = 86_400_000;
const hostile = "(kind = 'ips' OR action = 'blocked')";
const totals = [
  'COALESCE(SUM(hits), 0) AS count,',
  "COALESCE(SUM((action = 'blocked') * hits), 0) AS blocked,",
  "COALESCE(SUM((kind = 'ips') * hits), 0) AS ips,",
  "COALESCE(SUM((kind = 'flow') * hits), 0) AS flows,",
  "COALESCE(SUM((direction = 'inbound') * hits), 0) AS inbound,",
  "COALESCE(SUM((direction = 'outbound') * hits), 0) AS outbound,",
  'COALESCE(SUM(upload), 0) AS upload, COALESCE(SUM(download), 0) AS download,',
  'MIN(ts) AS first, MAX(ts) AS last',
].join(' ');

// Private, loopback, link-local and unique-local addresses belong to the home side when nothing is stored yet.
export function isPrivate(ip) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  const lower = ip.toLowerCase();
  return lower === '::1' || /^f[cd]/.test(lower) || /^fe[89ab]/.test(lower);
}

export function createHostDetails(database, {
  retentionDays = 30, networkName = () => null, geolocate = () => ({}), nameOf = () => null, limit = 15,
} = {}) {
  function queries(who, other) {
    const where = who + ' = ? AND ts >= ?';
    return {
      totals: database.prepare('SELECT ' + totals + ' FROM events WHERE ' + where),
      ports: database.prepare([
        'SELECT port, protocol, SUM(hits) AS count, SUM((action = \'blocked\') * hits) AS blocked,',
        "SUM((kind = 'ips') * hits) AS ips FROM events WHERE " + where + ' AND port IS NOT NULL',
        'GROUP BY port, protocol ORDER BY count DESC, port LIMIT ?',
      ].join(' ')),
      countries: database.prepare([
        "SELECT country, SUM(hits) AS count, SUM((action = 'blocked') * hits) AS blocked,",
        "SUM((kind = 'ips') * hits) AS ips FROM events WHERE " + where + ' AND country IS NOT NULL',
        'GROUP BY country ORDER BY count DESC, country LIMIT ?',
      ].join(' ')),
      // The other side of the traffic: external addresses for a device, home devices for an external address.
      partners: database.prepare([
        'SELECT ' + other + ' AS address, SUM(hits) AS count, SUM((action = \'blocked\') * hits) AS blocked,',
        "SUM((kind = 'ips') * hits) AS ips, MAX(country) AS country, MAX(network) AS network, MAX(ts) AS last,",
        'SUM(upload) AS upload, SUM(download) AS download',
        'FROM events WHERE ' + where + ' AND ' + other + ' IS NOT NULL',
        'GROUP BY ' + other + ' ORDER BY count DESC, address LIMIT ?',
      ].join(' ')),
      attackers: database.prepare([
        'SELECT ' + other + ' AS address, SUM(hits) AS count, SUM((action = \'blocked\') * hits) AS blocked,',
        "SUM((kind = 'ips') * hits) AS ips, MAX(country) AS country, MAX(network) AS network, MAX(ts) AS last",
        'FROM events WHERE ' + where + ' AND ' + hostile + ' AND ' + other + ' IS NOT NULL',
        'GROUP BY ' + other + ' ORDER BY ips DESC, count DESC, address LIMIT ?',
      ].join(' ')),
      // IPS signatures and the firewall rules or policies that blocked the traffic.
      signatures: database.prepare([
        'SELECT label, kind, SUM(hits) AS count, MAX(ts) AS last FROM events',
        'WHERE ' + where + ' AND ' + hostile + ' AND label IS NOT NULL',
        "GROUP BY kind, label ORDER BY kind = 'ips' DESC, count DESC, label LIMIT ?",
      ].join(' ')),
      timeline: database.prepare([
        'SELECT CAST((ts - ?) / ' + day + ' AS INTEGER) AS bucket, SUM(hits) AS count,',
        "SUM((action = 'blocked') * hits) AS blocked, SUM((kind = 'ips') * hits) AS ips,",
        'SUM(' + hostile + ' * hits) AS hostile, SUM(upload) AS upload, SUM(download) AS download',
        'FROM events WHERE ' + where + ' GROUP BY bucket',
      ].join(' ')),
      place: database.prepare('SELECT country, city, network FROM events WHERE ' + where +
        ' AND country IS NOT NULL ORDER BY ts DESC LIMIT 1'),
    };
  }
  const roles = { local: queries(localSide, remote), remote: queries(remote, localSide) };

  // offset: minutes to add to UTC for the viewer's local day (Sweden in winter is 60).
  function details(ip, { now = Date.now(), offset = 0 } = {}) {
    const since = now - retentionDays * day;
    const local = roles.local.totals.get(ip, since);
    const external = roles.remote.totals.get(ip, since);
    const role = local.count > external.count ? 'local' : external.count > 0 ? 'remote' : isPrivate(ip) ? 'local' : 'remote';
    const q = roles[role];
    const summary = role === 'local' ? local : external;
    const shift = Math.round(-offset * 60_000) || 0;
    // Day buckets in the viewer's time zone, oldest first, with empty days filled in.
    const byBucket = new Map(q.timeline.all(shift, ip, since).map(row => [row.bucket, row]));
    const lastBucket = Math.floor((now - shift) / day);
    const timeline = [];
    for (let bucket = lastBucket - retentionDays + 1; bucket <= lastBucket; bucket++) {
      const row = byBucket.get(bucket);
      timeline.push({
        day: bucket * day + shift, count: row?.count ?? 0, blocked: row?.blocked ?? 0, ips: row?.ips ?? 0, hostile: row?.hostile ?? 0,
        upload: row?.upload ?? 0, download: row?.download ?? 0,
      });
    }
    const stored = q.place.get(ip, since);
    const geo = role === 'remote' ? geolocate(ip) ?? {} : {};
    const withNames = rows => rows.map(row => role === 'remote'
      ? { ...row, name: nameOf(row.address) }
      : { ...row, network: row.network ?? networkName(row.address) });
    return {
      ip,
      role,
      name: role === 'local' ? nameOf(ip) : null,
      country: geo.country ?? stored?.country ?? null,
      city: geo.city ?? stored?.city ?? null,
      network: role === 'remote' ? geo.network ?? stored?.network ?? networkName(ip) : null,
      since,
      retentionDays,
      ...summary,
      ports: q.ports.all(ip, since, limit),
      countries: role === 'local' ? q.countries.all(ip, since, limit) : [],
      partners: withNames(q.partners.all(ip, since, limit)),
      attackers: role === 'local' ? withNames(q.attackers.all(ip, since, limit)) : [],
      signatures: q.signatures.all(ip, since, limit),
      timeline,
    };
  }
  return { details };
}
