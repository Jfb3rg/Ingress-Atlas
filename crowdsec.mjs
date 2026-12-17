// Reads CrowdSec's active decisions (what `cscli decisions list` shows) from the Local API, read-only.
// Uses its own bouncer key and the stream endpoint: one full list at start and every hour, small changes in between.
// The decisions only live in memory; a restart simply fetches the full list again.
import { isIP } from 'node:net';

const units = { ns: 1e-6, us: 1e-3, µs: 1e-3, ms: 1, s: 1000, m: 60_000, h: 3_600_000 };

// Go durations as LAPI sends them, e.g. "3h59m58.1234s" or "-2s". Returns milliseconds or null.
export function parseDuration(text) {
  const value = String(text ?? '').trim();
  const match = /^(-?)((?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+)$/.exec(value);
  if (!match) return null;
  let total = 0;
  for (const [, number, unit] of match[2].matchAll(/(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g)) total += Number(number) * units[unit];
  return match[1] ? -total : total;
}

// Groups in the panel. "Egna" are the ones cscli decisions list shows without --all.
export function originGroup(origin) {
  const value = String(origin ?? '').toLowerCase();
  if (value === 'capi') return 'community';
  if (value === 'lists') return 'lists';
  if (value === 'cscli' || value === 'console' || value === 'cscli-import') return 'manual';
  return 'local';
}

function clean(value, max = 200) {
  // Strips control characters and invisible marks that sneak in when a key is pasted.
  return String(value ?? '').replace(/[\u0000-\u001f\u007f\u00a0\u200b-\u200f\u2028-\u202f\u2060\ufeff]/g, '').trim().slice(0, max);
}

export function crowdsecConfig(env) {
  const apiKey = clean(env.CROWDSEC_API_KEY, 500);
  const rawUrl = clean(env.CROWDSEC_URL, 500);
  if (!apiKey && !rawUrl) return null;
  if (!apiKey) throw new Error('CROWDSEC_API_KEY saknas. Skapa en nyckel med: docker exec crowdsec cscli bouncers add ingress-atlas');
  if (!rawUrl) throw new Error('CROWDSEC_URL saknas, t.ex. http://192.168.1.10:8081');
  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl) ? rawUrl : 'http://' + rawUrl);
  } catch {
    throw new Error('CROWDSEC_URL är ingen giltig adress: ' + rawUrl);
  }
  if (!/^https?:$/.test(url.protocol)) throw new Error('CROWDSEC_URL måste börja med http:// eller https://');
  const pollSeconds = Number(clean(env.CROWDSEC_POLL_SECONDS) || 60);
  if (!Number.isInteger(pollSeconds) || pollSeconds < 10 || pollSeconds > 3600) {
    throw new Error('CROWDSEC_POLL_SECONDS måste vara 10–3600.');
  }
  // The address may be given with or without /v1 at the end.
  const base = url.href.replace(/\/+$/, '').replace(/\/v1$/i, '');
  return { url: base, apiKey, pollSeconds };
}

// A bad CrowdSec setting only turns the panel off and shows why; it never stops the app.
export function safeCrowdsecConfig(env, log = console.error) {
  try {
    return { config: crowdsecConfig(env), error: null };
  } catch (error) {
    log('CrowdSec är avstängt: ' + error.message);
    return { config: null, error: error.message };
  }
}

const keyOf = decision => String(decision.scope ?? 'Ip').toLowerCase() + ':' + String(decision.value);

export function createCrowdsec(config, {
  send = fetch, now = Date.now, geolocate = () => ({}), error = null, resyncMs = 3_600_000, timeoutMs = 30_000,
} = {}) {
  const decisions = new Map();
  const status = {
    enabled: Boolean(config), url: config?.url ?? null, lastPoll: null, lastOk: null, lastSync: null, lastError: error,
    polls: 0, added: 0, removed: 0, total: 0,
  };
  let running = false;
  let needsSync = true;

  function read(raw, time) {
    if (!raw || typeof raw !== 'object' || raw.value == null) return null;
    const scope = clean(raw.scope || 'Ip', 40);
    const value = clean(raw.value, 100);
    const until = raw.until ? Date.parse(raw.until) : NaN;
    const left = parseDuration(raw.duration);
    const expires = Number.isFinite(until) ? until : left === null ? null : time + left;
    const ip = /^ip$/i.test(scope) && isIP(value) ? value : null;
    const geo = ip ? geolocate(ip) ?? {} : {};
    return {
      id: raw.id ?? null, value, scope, ip, type: clean(raw.type || 'ban', 40), origin: clean(raw.origin, 60),
      group: originGroup(raw.origin), scenario: clean(raw.scenario, 200), simulated: raw.simulated === true,
      until: expires, country: geo.country ?? (/^[A-Z]{2}$/.test(raw.country ?? '') ? raw.country : null), firstSeen: time,
    };
  }

  function prune(time) {
    for (const [key, decision] of decisions) if (decision.until !== null && decision.until <= time) decisions.delete(key);
  }

  async function poll() {
    if (!config || running) return status;
    running = true;
    const time = now();
    status.polls++;
    status.lastPoll = time;
    const startup = needsSync || status.lastSync === null || time - status.lastSync >= resyncMs;
    try {
      const response = await send(config.url + '/v1/decisions/stream?startup=' + startup, {
        headers: { 'X-Api-Key': config.apiKey, Accept: 'application/json', 'User-Agent': 'ingress-atlas' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (response?.status === 403 || response?.status === 401) {
        throw new Error('CrowdSec nekade API-nyckeln (HTTP ' + response.status + '). Skapa en ny med: docker exec crowdsec cscli bouncers add ingress-atlas');
      }
      if (!response?.ok) throw new Error('CrowdSec svarade HTTP ' + (response?.status ?? 'inget'));
      let body;
      try {
        body = await response.json();
      } catch {
        throw new Error('CrowdSec svarade inte med JSON. Stämmer CROWDSEC_URL (LAPI-porten, oftast 8080 eller 8081)?');
      }
      const fresh = Array.isArray(body?.new) ? body.new : [];
      const gone = Array.isArray(body?.deleted) ? body.deleted : [];
      if (startup) {
        // A full list replaces everything, but keeps when each decision was first seen.
        const before = new Map(decisions);
        decisions.clear();
        for (const raw of fresh) {
          const decision = read(raw, time);
          if (!decision) continue;
          const key = keyOf(decision);
          decision.firstSeen = before.get(key)?.firstSeen ?? time;
          decisions.set(key, decision);
        }
        status.lastSync = time;
        needsSync = false;
      } else {
        for (const raw of gone) {
          if (raw?.value != null && decisions.delete(keyOf(raw))) status.removed++;
        }
        for (const raw of fresh) {
          const decision = read(raw, time);
          if (!decision) continue;
          const key = keyOf(decision);
          if (!decisions.has(key)) status.added++;
          else decision.firstSeen = decisions.get(key).firstSeen;
          decisions.set(key, decision);
        }
      }
      prune(time);
      status.total = decisions.size;
      status.lastOk = time;
      status.lastError = null;
    } catch (failure) {
      // A lost answer may have carried changes, so the next poll fetches the full list again.
      needsSync = true;
      status.lastError = failure.name === 'TimeoutError' ? 'CrowdSec svarade inte i tid (' + config.url + ')' :
        failure instanceof TypeError || failure.cause ? 'Kunde inte nå CrowdSec på ' + config.url +
          ((failure.cause?.code ?? failure.cause?.errors?.[0]?.code) ? ' (' + (failure.cause.code ?? failure.cause.errors[0].code) + ')' : '') :
          failure.message;
    } finally {
      running = false;
    }
    return status;
  }

  function all() {
    prune(now());
    return [...decisions.values()];
  }

  // The decision for one address, or null.
  function lookup(ip) {
    const decision = decisions.get('ip:' + String(ip).toLowerCase());
    return decision && (decision.until === null || decision.until > now()) ? decision : null;
  }

  // Test and demo hook: adds decisions as if LAPI had sent them.
  function load(list, time = now()) {
    for (const raw of list) {
      const decision = read(raw, time);
      if (decision) decisions.set(keyOf(decision), decision);
    }
    status.total = decisions.size;
  }

  return { poll, status, all, lookup, load };
}

const remote = 'COALESCE(peer, source)';

// Builds the panel: decisions per group, the own decisions in full, a summary of the big community list and every
// blocked address that Ingress Atlas has also seen in the stored history.
export function createCrowdsecView(database, crowdsec, { retentionDays = 30, limit = 300 } = {}) {
  // One index seek per address (events_remote in store.mjs), so even a large community list stays cheap.
  const seen = database.prepare([
    'SELECT COALESCE(SUM(hits), 0) AS count,',
    "COALESCE(SUM((kind = 'ips' OR action = 'blocked') * hits), 0) AS hostile, MAX(ts) AS last",
    'FROM events WHERE ' + remote + ' = ? AND ts >= ?',
  ].join(' '));

  function top(rows, field, count = 10) {
    const counts = new Map();
    for (const row of rows) {
      const label = row[field];
      if (label) counts.set(label, (counts.get(label) ?? 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
      .slice(0, count).map(([label, count]) => ({ label, count }));
  }

  function view(now = Date.now()) {
    const since = now - retentionDays * 86_400_000;
    const list = crowdsec.all();
    const groups = { local: 0, manual: 0, community: 0, lists: 0 };
    const matches = [];
    for (const decision of list) {
      groups[decision.group]++;
      if (!decision.ip) continue;
      const row = seen.get(decision.ip, since);
      if (row.count > 0) matches.push({ ...decision, seen: { ...row } });
    }
    const withSeen = decision => {
      if (!decision.ip) return { ...decision, seen: null };
      const row = seen.get(decision.ip, since);
      return { ...decision, seen: row.count ? { ...row } : null };
    };
    const own = list.filter(decision => decision.group === 'local' || decision.group === 'manual')
      .sort((a, b) => b.firstSeen - a.firstSeen || (b.until ?? Infinity) - (a.until ?? Infinity) || a.value.localeCompare(b.value));
    const community = list.filter(decision => decision.group === 'community' || decision.group === 'lists');
    matches.sort((a, b) => (b.seen.last ?? 0) - (a.seen.last ?? 0) || b.seen.count - a.seen.count);
    return {
      total: list.length,
      groups,
      own: own.slice(0, limit).map(withSeen),
      ownTruncated: own.length > limit,
      community: {
        total: community.length,
        scenarios: top(community, 'scenario'),
        countries: top(community, 'country'),
      },
      ownScenarios: top(own, 'scenario'),
      ownCountries: top(own, 'country'),
      matches: matches.slice(0, limit),
      matchesTruncated: matches.length > limit,
      matchCount: matches.length,
    };
  }
  return { view };
}
