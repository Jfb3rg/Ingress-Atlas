import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { publicIP } from './unifi.mjs';
import { cleanName } from './devices.mjs';

// Reads blocked traffic from the UniFi Network application on the gateway (the "Flows" view under Insights).
// Syslog and NetFlow from a UCG rarely say whether a connection was blocked, but the controller keeps that record.
const blockedAction = /^(block|drop|deny|reject)/i;

function post(url, body, options) {
  return call('POST', url, body, options);
}

export function call(method, url, body, { apiKey, verifyTls, timeoutMs }) {
  const payload = body === undefined ? '' : JSON.stringify(body);
  const send = url.protocol === 'http:' ? httpRequest : httpsRequest;
  return new Promise((resolve, reject) => {
    const req = send(url, {
      method,
      // The gateway serves a self-signed certificate unless the owner has installed one.
      rejectUnauthorized: verifyTls,
      timeout: timeoutMs,
      headers: {
        'X-API-KEY': apiKey,
        Accept: 'application/json',
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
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
        if (response.statusCode === 404) return reject(new Error('UniFi har inte adressen ' + url.pathname + ' (HTTP 404)'));
        if (response.statusCode < 200 || response.statusCode >= 300) {
          return reject(new Error('UniFi svarade HTTP ' + response.statusCode + reason(text)));
        }
        if (method === 'DELETE' && !text.trim()) return resolve(null);
        try {
          resolve(JSON.parse(text));
        } catch {
          reject(new Error('UniFi svarade inte med JSON'));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('UniFi svarade inte i tid')));
    req.on('error', reject);
    req.end(payload || undefined);
  });
}

// The integration API explains a refused change in "message".
function reason(text) {
  try {
    const { message } = JSON.parse(text);
    return typeof message === 'string' && message ? ': ' + message.slice(0, 300) : '';
  } catch {
    return '';
  }
}

// The integration API wants the site's own id, not the short name used by the classic API.
export async function unifiSiteId(url, site, options) {
  const document = await call('GET', new URL('/proxy/network/integration/v1/sites', url), undefined, options);
  const sites = [document, document?.data, document?.data?.data].find(Array.isArray) ?? [];
  const match = sites.find(entry => entry.internalReference === site) ??
    sites.find(entry => String(entry.name ?? '').toLowerCase() === site.toLowerCase()) ?? (sites.length === 1 ? sites[0] : null);
  if (!match?.id) throw new Error('hittade inte siten ' + site);
  return match.id;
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
      sourcePort: port(source.port ?? row.src_port),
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
  const total = database.prepare('SELECT COUNT(*) AS flows, COALESCE(SUM(hits), 0) AS hits FROM unifi_flows');
  return {
    total: () => ({ ...total.get() }),
    get: id => read.get(id)?.hits,
    set: (id, hits, ts = Date.now()) => write.run(id, hits, ts),
    prune: (now = Date.now()) => prune.run(now - retentionDays * 86_400_000),
  };
}

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

// Polls the controller and hands every newly blocked flow (or a flow whose count has grown) to onEvent.
// The controller returns a limited number of rows per request and may ignore paging, so a window that comes back
// full is split in two until every part fits.
// History is fetched newest first and a few chunks per poll (backfillChunks), so the gateway never gets a burst of
// requests and a failed chunk is simply tried again on the next poll.
// Each poll looks overlapMs back again, because the controller can list a flow some minutes after it started;
// the seen table keeps such a flow from being counted twice.
export function unifiPoller({ url, apiKey, site = 'default', verifyTls = false, timeoutMs = 15_000,
  pageSize = 500, maxPages = 20, fullAt = 50, minWindowMs = 30_000, chunkMs = 6 * 3_600_000,
  overlapMs = 30 * 60_000, backfillMs = 30 * 86_400_000, backfillChunks = 4, pauseMs = 0, seen = memorySeen(), onEvent }) {
  const base = new URL(url);
  if (!/^https?:$/.test(base.protocol)) throw new Error('UNIFI_URL måste börja med https://');
  const endpoint = new URL('/proxy/network/v2/api/site/' + encodeURIComponent(site) + '/traffic-flows', base);
  let since = null;
  let cursor = null;
  let oldest = null;
  let running = false;
  // New and already stored blocked rows in the poll that is running now.
  let pollNew = 0;
  let pollKnown = 0;
  const status = {
    enabled: true, lastPoll: null, lastOk: null, lastError: null, polls: 0, requests: 0, rows: 0, lastRows: 0,
    started: Date.now(), blockedRows: 0, blocked: 0, lastNew: 0, lastKnown: 0, stored: null, skipped: 0, splits: 0, sample: null, skippedSample: null, shape: null, backfill: null,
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
      if (added <= 0) {
        pollKnown++;
        continue;
      }
      fresh++;
      seen.set(key, flow.hits, now);
      // A flow seen before has grown since then, so its new hits belong to now.
      const time = before ? now : Math.min(now, flow.time ?? now);
      if (onEvent(flow.event, time, added)) {
        status.blocked += added;
        pollNew += added;
      } else {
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
      if (status.requests && pauseMs) await wait(pauseMs);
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

  function backfillStatus() {
    status.backfill = { days: Math.round(backfillMs / 864_000) / 100, done: cursor <= oldest, fetchedFrom: cursor, target: oldest };
  }

  async function poll(now = Date.now()) {
    if (running) return status;
    running = true;
    status.polls++;
    status.lastPoll = now;
    pollNew = 0;
    pollKnown = 0;
    if (since == null) {
      oldest = now - backfillMs;
      cursor = Math.max(oldest, now - chunkMs);
    }
    const start = since == null ? cursor : since - overlapMs;
    try {
      let rows = 0;
      for (let from = start; from < now; from += chunkMs) rows += await collect(from, Math.min(now, from + chunkMs), now);
      since = now;
      // Then walk a little further back in time, until the whole retention window has been fetched once.
      for (let step = 0; step < backfillChunks && cursor > oldest; step++) {
        const from = Math.max(oldest, cursor - chunkMs);
        rows += await collect(from, cursor, now);
        cursor = from;
      }
      status.lastRows = rows;
      status.lastNew = pollNew;
      status.lastKnown = pollKnown;
      status.lastOk = Date.now();
      status.lastError = null;
      seen.prune?.(now);
      if (seen.total) status.stored = seen.total();
    } catch (error) {
      status.lastError = error.message;
    } finally {
      backfillStatus();
      running = false;
    }
    return status;
  }
  return { poll, status };
}

// The name UniFi shows for a client: the alias set in UniFi first, then the name the device reports itself.
function clientName(client) {
  for (const value of [client?.name, client?.display_name, client?.hostname, client?.oui_name]) {
    // Clients without an alias are often named by their MAC address; skip that and try the next field.
    const name = typeof value === 'string' ? cleanName(value) : null;
    if (name) return name;
  }
  return null;
}

// Reads the names of the gateway's clients so the device view can show them without a manual list.
// Three sources are tried, because which ones accept an API key differs between UniFi releases:
// the official integration API (connected clients), the classic list of active clients and the classic list of
// every known client (also offline ones, with the alias and the fixed or last address).
export function unifiClients({ url, apiKey, site = 'default', verifyTls = false, timeoutMs = 15_000, onName }) {
  const base = new URL(url);
  const options = { apiKey, verifyTls, timeoutMs };
  const get = path => call('GET', new URL(path, base), undefined, options);
  const status = { lastPoll: null, lastOk: null, lastError: null, names: 0, sources: {}, sample: null };
  let running = false;

  const list = document => [document, document?.data, document?.data?.data].find(Array.isArray) ?? [];

  async function integration() {
    const id = await unifiSiteId(base, site, options);
    const clients = [];
    for (let offset = 0; offset < 5_000; offset += 200) {
      const document = await get('/proxy/network/integration/v1/sites/' + encodeURIComponent(id) + '/clients?offset=' + offset + '&limit=200');
      const page = list(document);
      clients.push(...page.map(client => ({ ip: client.ipAddress ?? client.ip, name: clientName(client), raw: client })));
      if (page.length < 200 || clients.length >= Number(document?.totalCount ?? Infinity)) break;
    }
    return clients;
  }

  async function active() {
    return list(await get('/proxy/network/api/s/' + encodeURIComponent(site) + '/stat/sta'))
      .map(client => ({ ip: client.ip, name: clientName(client), raw: client }));
  }

  async function known() {
    return list(await get('/proxy/network/api/s/' + encodeURIComponent(site) + '/rest/user'))
      .map(client => ({ ip: client.use_fixedip && client.fixed_ip ? client.fixed_ip : client.last_ip ?? client.fixed_ip, name: clientName(client), raw: client }));
  }

  async function poll(now = Date.now()) {
    if (running) return status;
    running = true;
    status.lastPoll = now;
    const names = new Map();
    // Known clients go first; the connected lists come after them, so a current address wins over an old one.
    for (const [key, read] of [['known', known], ['active', active], ['integration', integration]]) {
      try {
        const clients = await read();
        let named = 0;
        for (const client of clients) {
          if (!client.ip || !client.name) continue;
          names.set(String(client.ip), client.name);
          named++;
          status.sample ??= client.raw;
        }
        status.sources[key] = { ok: true, clients: clients.length, named };
      } catch (error) {
        status.sources[key] = { ok: false, error: error.message };
      }
    }
    try {
      for (const [ip, name] of names) onName(ip, name, now);
    } finally {
      running = false;
    }
    status.names = names.size;
    const failed = Object.values(status.sources).filter(source => !source.ok);
    if (failed.length === 3) status.lastError = failed[0].error;
    else {
      status.lastError = null;
      status.lastOk = now;
    }
    return status;
  }
  return { poll, status };
}
