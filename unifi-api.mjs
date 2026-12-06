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
      label: name ? name + (risk && risk !== 'low' && risk !== 'none' ? ' (risk ' + risk + ')' : '') : 'UniFi Flows',
      directionHint: /^(incoming|inbound|in|ingress)$/.test(direction) ? 'inbound' :
        /^(outgoing|outbound|out|egress)$/.test(direction) ? 'outbound' : guess,
      cef: true,
    },
  };
}

// Polls the controller and hands every newly blocked flow (or a flow whose count has grown) to onEvent.
export function unifiPoller({ url, apiKey, site = 'default', verifyTls = false, timeoutMs = 15_000,
  pageSize = 500, maxPages = 10, overlapMs = 120_000, backfillMs = 86_400_000, filter = null, onEvent }) {
  const base = new URL(url);
  if (!/^https?:$/.test(base.protocol)) throw new Error('UNIFI_URL måste börja med https://');
  const endpoint = new URL('/proxy/network/v2/api/site/' + encodeURIComponent(site) + '/traffic-flows', base);
  // Remembers the count already stored for each flow id, so a flow seen again only adds its new hits.
  const seen = new Map();
  let since = null;
  const status = {
    enabled: true, lastPoll: null, lastOk: null, lastError: null, polls: 0, rows: 0, lastRows: 0, blockedRows: 0,
    blocked: 0, skipped: 0, sample: null, skippedSample: null, shape: null,
  };

  function rowsOf(document) {
    for (const value of [document, document?.data, document?.data?.data, document?.flows, document?.items, document?.data?.flows]) {
      if (Array.isArray(value)) return value;
    }
    status.shape = document && typeof document === 'object' ? Object.keys(document).slice(0, 20) : typeof document;
    return [];
  }
  async function fetchRows(from, now, page, filtered) {
    const document = await post(endpoint, {
      timestampFrom: from, timestampTo: now, pageNumber: page, pageSize, search_text: '',
      action: filtered ? ['blocked'] : [], direction: [], protocol: [], policy: [], policy_type: [],
    }, { apiKey, verifyTls, timeoutMs });
    return { document, list: rowsOf(document) };
  }

  async function poll(now = Date.now()) {
    status.polls++;
    status.lastPoll = now;
    const from = since == null ? now - backfillMs : since - overlapMs;
    let rows = 0;
    try {
      // If the blocked filter is spelled differently in this release, fetch everything and filter here.
      let filtered = filter !== false;
      for (let page = 0; page < maxPages; page++) {
        let { document, list } = await fetchRows(from, now, page, filtered);
        if (page === 0 && filtered && !list.length && filter === null) {
          ({ document, list } = await fetchRows(from, now, page, false));
          if (list.length) filtered = false;
        }
        let fresh = 0;
        for (const row of list) {
          rows++;
          status.sample ??= row;
          const flow = readFlowRow(row);
          if (!flow) continue;
          status.blockedRows++;
          const key = flow.id ?? JSON.stringify([flow.time, flow.event.source, flow.event.destination, flow.event.port]);
          const before = seen.get(key) ?? 0;
          const added = flow.hits - before;
          seen.delete(key);
          seen.set(key, Math.max(flow.hits, before));
          if (added <= 0) continue;
          fresh++;
          // A flow seen before has grown since the last poll, so its new hits belong to now.
          const time = before ? now : Math.min(now, flow.time ?? now);
          if (onEvent(flow.event, time, added)) status.blocked += added;
          else {
            status.skipped++;
            status.skippedSample = row;
          }
        }
        while (seen.size > 50_000) seen.delete(seen.keys().next().value);
        // Some releases ignore paging and return the same rows again; stop as soon as a page adds nothing.
        if (!fresh || !(document?.has_next ?? list.length >= pageSize)) break;
      }
      since = now;
      status.rows += rows;
      status.lastRows = rows;
      status.lastOk = Date.now();
      status.lastError = null;
    } catch (error) {
      status.lastError = error.message;
    }
    return status;
  }
  return { poll, status };
}
