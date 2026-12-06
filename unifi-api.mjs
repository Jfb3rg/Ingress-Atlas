import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { publicIP } from './unifi.mjs';

// Reads blocked traffic from the UniFi Network application on the gateway (the "Flows" view under Insights).
// Syslog and NetFlow from a UCG rarely say whether a connection was blocked, but the controller keeps that record.
const blockedAction = /^(block|drop|deny|reject)/i;

function post(url, body, { apiKey, verifyTls, timeoutMs }) {
  const payload = JSON.stringify(body);
  const send = url.protocol === 'http:' ? httpRequest : httpsRequest;
  return new Promise((resolve, reject) => {
    const req = send(url, {
      method: 'POST',
      // The gateway serves a self-signed certificate unless the owner has installed one.
      rejectUnauthorized: verifyTls,
      timeout: timeoutMs,
      headers: {
        'X-API-KEY': apiKey,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Content-Length': Buffer.byteLength(payload),
      },
    }, response => {
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 20_000_000) req.destroy(new Error('För stort svar från UniFi'));
        else chunks.push(chunk);
      });
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        if (response.statusCode === 401 || response.statusCode === 403) {
          return reject(new Error('UniFi nekade API-nyckeln (HTTP ' + response.statusCode + ')'));
        }
        if (response.statusCode < 200 || response.statusCode >= 300) {
          return reject(new Error('UniFi svarade HTTP ' + response.statusCode));
        }
        try {
          resolve(JSON.parse(text));
        } catch {
          reject(new Error('UniFi svarade inte med JSON'));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('UniFi svarade inte i tid')));
    req.on('error', reject);
    req.end(payload);
  });
}

function milliseconds(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return null;
  return number < 1e12 ? number * 1000 : number;
}

function policyName(row) {
  const policies = Array.isArray(row.policies) ? row.policies : row.policy ? [row.policy] : [];
  for (const policy of policies) {
    const name = typeof policy === 'string' ? policy :
      policy?.name ?? policy?.policy_name ?? policy?.internal_type ?? policy?.type;
    if (name) return String(name);
  }
  return null;
}

function port(value) {
  const number = Number(value);
  return Number.isInteger(number) && number > 0 && number <= 65535 ? number : null;
}

// Turns one row from /v2/api/site/<site>/traffic-flows into the parser's event shape, or null when it was not blocked.
export function readFlowRow(row) {
  if (!row || typeof row !== 'object' || !blockedAction.test(String(row.action ?? ''))) return null;
  const source = row.source ?? {};
  const destination = row.destination ?? {};
  const direction = String(row.direction ?? '').toLowerCase();
  const risk = String(row.risk ?? '').toLowerCase();
  const ips = Array.isArray(row.policies) && row.policies.some(policy => /ips|threat|intrusion/i.test(
    [policy?.type, policy?.internal_type, policy?.name].filter(Boolean).join(' ')));
  const name = policyName(row);
  const from = source.ip ?? source.client_ip ?? row.src_ip;
  const to = destination.ip ?? destination.client_ip ?? row.dst_ip;
  // Without a direction, a public sender means traffic from the internet that the gateway stopped.
  const guess = publicIP(from) ? 'inbound' : publicIP(to) ? 'outbound' : null;
  return {
    id: row.id == null ? null : String(row.id),
    time: milliseconds(row.time ?? row.flow_start_time ?? row.timestamp),
    hits: Math.max(1, Math.min(1e9, Math.floor(Number(row.count) || 1))),
    event: {
      source: from,
      destination: to,
      protocol: row.protocol ?? null,
      port: port(destination.port ?? row.dst_port),
      kind: ips ? 'ips' : 'firewall',
      action: 'blocked',
      label: row.ips?.signature ? String(row.ips.signature) :
        name ? name + (risk && risk !== 'low' && risk !== 'none' ? ' (risk ' + risk + ')' : '') : 'UniFi Flows',
      directionHint: /^(incoming|inbound|in|ingress)$/.test(direction) ? 'inbound' :
        /^(outgoing|outbound|out|egress)$/.test(direction) ? 'outbound' : guess,
      cef: true,
    },
  };
}

// Remembers how many hits were already stored per flow id. The default lives in memory; seenTable keeps it across restarts.
function memorySeen() {
  const map = new Map();
  return {
    get: id => map.get(id),
    set(id, hits) {
      map.delete(id);
      map.set(id, hits);
      while (map.size > 50_000) map.delete(map.keys().next().value);
    },
  };
}

export function seenTable(database, retentionDays) {
  database.exec('CREATE TABLE IF NOT EXISTS unifi_flows (id TEXT PRIMARY KEY, hits INTEGER NOT NULL, ts INTEGER NOT NULL)');
  const read = database.prepare('SELECT hits FROM unifi_flows WHERE id = ?');
  const write = database.prepare('INSERT INTO unifi_flows (id, hits, ts) VALUES (?, ?, ?) ' +
    'ON CONFLICT(id) DO UPDATE SET hits = excluded.hits, ts = excluded.ts');
  const prune = database.prepare('DELETE FROM unifi_flows WHERE ts < ?');
  return {
    get: id => read.get(id)?.hits,
    set: (id, hits, ts = Date.now()) => write.run(id, hits, ts),
    prune: (now = Date.now()) => prune.run(now - retentionDays * 86_400_000),
  };
}

// Polls the controller and hands every newly blocked flow (or a flow whose count has grown) to onEvent.
// The controller returns a limited number of rows per request and may ignore paging, so a window that comes back
// full is split in two until every part fits.
export function unifiPoller({ url, apiKey, site = 'default', verifyTls = false, timeoutMs = 15_000,
  pageSize = 500, maxPages = 20, fullAt = 50, minWindowMs = 30_000, chunkMs = 6 * 3_600_000,
  overlapMs = 120_000, backfillMs = 7 * 86_400_000, seen = memorySeen(), onEvent }) {
  const base = new URL(url);
  if (!/^https?:$/.test(base.protocol)) throw new Error('UNIFI_URL måste börja med https://');
  const endpoint = new URL('/proxy/network/v2/api/site/' + encodeURIComponent(site) + '/traffic-flows', base);
  let since = null;
  const status = {
    enabled: true, lastPoll: null, lastOk: null, lastError: null, polls: 0, requests: 0, rows: 0, lastRows: 0,
    blockedRows: 0, blocked: 0, skipped: 0, splits: 0, sample: null, skippedSample: null, shape: null,
  };

  function rowsOf(document) {
    for (const value of [document, document?.data, document?.data?.data, document?.flows, document?.items, document?.data?.flows]) {
      if (Array.isArray(value)) return value;
    }
    status.shape = document && typeof document === 'object' ? Object.keys(document).slice(0, 20) : typeof document;
    return [];
  }

  // Stores the rows not seen before; returns how many were new.
  function take(list, now) {
    let fresh = 0;
    for (const row of list) {
      status.rows++;
      status.sample ??= row;
      const flow = readFlowRow(row);
      if (!flow) continue;
      status.blockedRows++;
      const key = flow.id ?? JSON.stringify([flow.time, flow.event.source, flow.event.destination, flow.event.port]);
      const before = seen.get(key) ?? 0;
      const added = flow.hits - before;
      if (added <= 0) continue;
      fresh++;
      seen.set(key, flow.hits, now);
      // A flow seen before has grown since then, so its new hits belong to now.
      const time = before ? now : Math.min(now, flow.time ?? now);
      if (onEvent(flow.event, time, added)) status.blocked += added;
      else {
        status.skipped++;
        status.skippedSample = row;
      }
    }
    return fresh;
  }

  async function collect(from, to, now) {
    let rows = 0;
    let full = false;
    for (let page = 0; page < maxPages; page++) {
      status.requests++;
      const document = await post(endpoint, {
        timestampFrom: from, timestampTo: to, pageNumber: page, pageSize, search_text: '',
        action: ['blocked'], direction: [], protocol: [], policy: [], policy_type: [],
      }, { apiKey, verifyTls, timeoutMs });
      const list = rowsOf(document);
      rows += list.length;
      const fresh = take(list, now);
      full = list.length >= Math.min(fullAt, pageSize);
      if (!fresh || !list.length || document?.has_next === false || (document?.has_next === undefined && !full)) break;
      full = false;
    }
    if (full && to - from > minWindowMs) {
      status.splits++;
      const middle = Math.floor((from + to) / 2);
      return rows + await collect(from, middle, now) + await collect(middle, to, now);
    }
    return rows;
  }

  async function poll(now = Date.now()) {
    status.polls++;
    status.lastPoll = now;
    const start = since == null ? now - backfillMs : since - overlapMs;
    try {
      let rows = 0;
      for (let from = start; from < now; from += chunkMs) rows += await collect(from, Math.min(now, from + chunkMs), now);
      since = now;
      status.lastRows = rows;
      status.lastOk = Date.now();
      status.lastError = null;
      seen.prune?.(now);
    } catch (error) {
      status.lastError = error.message;
    }
    return status;
  }
  return { poll, status };
}
