// Trends for hostile traffic (IPS alerts and blocked traffic): the chosen period against the one just before it,
// a timeline with the previous period laid over it, and where the attacks come from per country.
const remote = 'COALESCE(peer, source)';
const hostile = "(kind = 'ips' OR action = 'blocked') AND " + remote + ' IS NOT NULL';
const minute = 60_000;
const hour = 3_600_000;
const day = 86_400_000;
export const countryLimit = 60;

// Bars per period: minutes for 15 min, five minutes for an hour, hours for a day, otherwise local days.
export function bucketSize(window) {
  if (window <= 15 * minute) return minute;
  if (window <= hour) return 5 * minute;
  if (window <= day) return hour;
  return day;
}

export function createTrends(database, { retentionDays = 30 } = {}) {
  const totals = database.prepare([
    'SELECT COALESCE(SUM(hits), 0) AS hits, COALESCE(SUM((kind = \'ips\') * hits), 0) AS ips,',
    "COALESCE(SUM((action = 'blocked') * hits), 0) AS blocked,",
    'COUNT(DISTINCT ' + remote + ') AS addresses, COUNT(DISTINCT country) AS countries',
    'FROM events WHERE ts >= ? AND ts < ? AND ' + hostile,
  ].join(' '));
  // Addresses in the window that never showed up as hostile before it (within the stored history).
  const fresh = database.prepare([
    'SELECT COUNT(*) AS count FROM (SELECT DISTINCT ' + remote + ' AS address FROM events',
    'WHERE ts >= ? AND ts < ? AND ' + hostile + ') AS current',
    'WHERE NOT EXISTS (SELECT 1 FROM events AS earlier WHERE COALESCE(earlier.peer, earlier.source) = current.address',
    "AND earlier.ts < ? AND (earlier.kind = 'ips' OR earlier.action = 'blocked'))",
  ].join(' '));
  const series = database.prepare([
    'SELECT CAST((ts - ?) / ? AS INTEGER) AS bucket, SUM(hits) AS hits, SUM((kind = \'ips\') * hits) AS ips',
    'FROM events WHERE ts >= ? AND ts < ? AND ' + hostile + ' GROUP BY bucket',
  ].join(' '));
  // The average position of the stored rows gives each country a point on the map without a separate table.
  const countries = database.prepare([
    'SELECT country, SUM(hits) AS hits, SUM((kind = \'ips\') * hits) AS ips,',
    'COUNT(DISTINCT ' + remote + ') AS addresses, AVG(lon) AS lon, AVG(lat) AS lat',
    'FROM events WHERE ts >= ? AND ts < ? AND country IS NOT NULL AND ' + hostile,
    'GROUP BY country ORDER BY hits DESC, country LIMIT ?',
  ].join(' '));
  const before = database.prepare([
    'SELECT country, SUM(hits) AS hits FROM events WHERE ts >= ? AND ts < ? AND country IS NOT NULL AND ' + hostile,
    'GROUP BY country',
  ].join(' '));
  const oldest = database.prepare('SELECT MIN(ts) AS ts FROM events');

  // window: length of the period in ms; offset: minutes to add to UTC for the viewer's local day (Sweden in winter is 60).
  function trends(window, { now = Date.now(), offset = 0 } = {}) {
    const since = now - window;
    const previousSince = since - window;
    const historyStart = oldest.get().ts ?? null;
    const kept = now - retentionDays * day;
    // The previous period is only a fair comparison when all of it is still stored.
    const comparable = previousSince >= kept && historyStart !== null && historyStart <= previousSince;

    const current = { ...totals.get(since, now) };
    current.newAddresses = fresh.get(since, now, since).count;
    const previous = comparable ? { ...totals.get(previousSince, since) } : null;

    const size = bucketSize(window);
    const shift = size === day ? Math.round(-offset * minute) || 0 : 0;
    const count = Math.round(window / size);
    const last = Math.floor((now - shift) / size);
    const first = last - count + 1;
    const start = first * size + shift;
    const byBucket = new Map(series.all(shift, size, start, now).map(row => [row.bucket, row]));
    // The same bars one period earlier, so each bar has its counterpart from the period before.
    const shiftBack = Math.round(window / size);
    const earlier = new Map(series.all(shift, size, start - shiftBack * size, start).map(row => [row.bucket + shiftBack, row]));
    const timeline = [];
    for (let bucket = first; bucket <= last; bucket++) {
      const row = byBucket.get(bucket);
      const old = earlier.get(bucket);
      const from = bucket * size + shift;
      timeline.push({
        start: from,
        hits: row?.hits ?? 0,
        ips: row?.ips ?? 0,
        // Null when that part of the previous period is no longer, or not yet, stored.
        previous: from - window >= kept && historyStart !== null && from - window + size > historyStart ? old?.hits ?? 0 : null,
      });
    }

    const previousByCountry = new Map(before.all(previousSince, since).map(row => [row.country, row.hits]));
    return {
      window,
      bucket: size,
      now,
      since,
      previousSince,
      comparable,
      historyStart,
      current,
      previous,
      timeline,
      countries: countries.all(since, now, countryLimit).map(row => ({
        ...row,
        previous: comparable ? previousByCountry.get(row.country) ?? 0 : null,
      })),
    };
  }
  return { trends };
}
