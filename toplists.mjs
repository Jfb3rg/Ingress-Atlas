// Top lists of hostile traffic: the external addresses, countries and ports behind IPS alerts and blocked traffic.
// Kept apart from the overview so the page can poll it less often and copy lists for a blocklist.

const remote = 'COALESCE(peer, source)';
// IPS alerts count even when UniFi let the packet through, since the signature still matched.
const hostile = "ts >= ? AND (kind = 'ips' OR action = 'blocked') AND " + remote + ' IS NOT NULL';
export const toplistLimit = 25;
export const blocklistLimit = 1000;

export function createToplists(database, { networkName = () => null } = {}) {
  const attackers = database.prepare([
    'SELECT ' + remote + ' AS address, SUM(hits) AS count,',
    "SUM((kind = 'ips') * hits) AS ips, SUM((action = 'blocked') * hits) AS blocked,",
    'COUNT(DISTINCT port) AS ports, MAX(country) AS country, MAX(network) AS network,',
    'MIN(ts) AS first, MAX(ts) AS last,',
    // Qualified names: a bare peer/source inside the subquery would refer to the subquery's own row.
    "(SELECT label FROM events AS signature WHERE COALESCE(signature.peer, signature.source) = COALESCE(outer_row.peer, outer_row.source)",
    "AND signature.kind = 'ips' AND signature.ts >= ? ORDER BY signature.ts DESC LIMIT 1) AS signature",
    'FROM events AS outer_row WHERE ' + hostile,
    'GROUP BY ' + remote + ' ORDER BY ips DESC, count DESC, address LIMIT ?',
  ].join(' '));
  const grouped = field => database.prepare([
    'SELECT ' + field + ' AS label, SUM(hits) AS count, COUNT(DISTINCT ' + remote + ') AS addresses,',
    "SUM((kind = 'ips') * hits) AS ips",
    'FROM events WHERE ' + hostile + ' AND ' + field + ' IS NOT NULL',
    'GROUP BY ' + field + ' ORDER BY count DESC, label LIMIT ?',
  ].join(' '));
  const countries = grouped('country');
  const ports = grouped('port');
  const addresses = database.prepare('SELECT ' + remote + ' AS address FROM events WHERE ' + hostile +
    ' GROUP BY ' + remote + " ORDER BY SUM((kind = 'ips') * hits) DESC, SUM(hits) DESC, address LIMIT ?");

  return {
    toplists(since, limit = toplistLimit) {
      return {
        attackers: attackers.all(since, since, limit).map(row => ({ ...row, network: row.network ?? networkName(row.address) })),
        countries: countries.all(since, limit),
        ports: ports.all(since, limit),
      };
    },
    // Every hostile address in the window, worst first, for pasting into a firewall group.
    blocklist(since, limit = blocklistLimit) {
      return addresses.all(since, limit).map(row => row.address);
    },
  };
}
