// Blocks the worst attackers in the UniFi gateway, and optionally the countries they come from.
//
// Uses the official integration API (UniFi Network 10+): one IPv4 list with the attackers and a few block policies.
// A wrong firewall rule can cut off the whole home network, so every policy must pass safePolicy():
//   - it only matches traffic from the External zone,
//   - it always names a list of public addresses or a list of countries, never "any",
//   - it only matches NEW connections, so answers to what the home itself opens (Usenet, web, streaming) always pass.
// Policies are created switched off, read back and checked, and only then switched on. Only policies carrying
// this module's marker are ever changed or removed.
import { isIP } from 'node:net';
import { publicIP } from './unifi.mjs';
import { call, unifiSiteId } from './unifi-api.mjs';

export const listName = 'Ingress Atlas angripare';
export const marker = 'Skapad av Ingress Atlas. Styrs från webbpanelen.';
const prefix = 'Ingress Atlas: ';
// UniFi refuses an empty list. This address is reserved for documentation and never appears on the internet.
const placeholder = '192.0.2.1';
// Never blocked, whatever the settings say.
const home = 'SE';
const day = 86_400_000;

function whole(env, name, fallback, min, max) {
  const text = String(env[name] ?? '').trim();
  const number = text ? Number(text) : fallback;
  if (!Number.isInteger(number) || number < min || number > max) throw new Error(name + ' måste vara ' + min + '–' + max + '.');
  return number;
}

export function countryCodes(value) {
  const parts = (Array.isArray(value) ? value : String(value ?? '').split(/[\s,;]+/)).map(part => String(part).trim().toUpperCase()).filter(Boolean);
  for (const part of parts) if (!/^[A-Z]{2}$/.test(part)) throw new Error('Ogiltig landskod: ' + part.slice(0, 20) + '. Använd två bokstäver, till exempel NL.');
  return [...new Set([home, ...parts])];
}

export function autoblockConfig(env) {
  return {
    // AUTOBLOCK=0 keeps everything off no matter what the panel says.
    locked: String(env.AUTOBLOCK ?? '').trim() === '0',
    minHits: whole(env, 'AUTOBLOCK_MIN_HITS', 10, 1, 1_000_000),
    days: whole(env, 'AUTOBLOCK_DAYS', 7, 1, 365),
    max: whole(env, 'AUTOBLOCK_MAX', 500, 1, 2000),
    countryMin: whole(env, 'AUTOBLOCK_COUNTRY_MIN', 3, 1, 1000),
    // Usenet providers are mostly in NL, DE and US, and Let's Encrypt renews certificates from the US.
    allow: countryCodes(String(env.AUTOBLOCK_ALLOW_COUNTRIES ?? '').trim() || 'NL,DE,US'),
  };
}

// A bad setting only turns the feature off and shows why; it never stops the app.
export function safeAutoblockConfig(env, log = console.error) {
  try {
    return { config: autoblockConfig(env), error: null };
  } catch (error) {
    log('Automatisk spärr är avstängd: ' + error.message);
    return { config: { ...autoblockConfig({}), locked: true }, error: error.message };
  }
}

const sameSet = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every(item => b.includes(item));

// True only for a policy that cannot stop the home's own traffic.
export function safePolicy(policy, externalId) {
  const filter = policy?.source?.trafficFilter;
  const ip = filter?.type === 'IP_ADDRESS' && filter.ipAddressFilter?.type === 'TRAFFIC_MATCHING_LIST' &&
    Boolean(filter.ipAddressFilter.trafficMatchingListId) && filter.ipAddressFilter.matchOpposite === false;
  const regions = filter?.type === 'REGION' ? filter.regionFilter?.regions : null;
  const region = Array.isArray(regions) && regions.length > 0 && !regions.includes(home) && filter.regionFilter.matchOpposite !== true;
  return Boolean(externalId) && policy?.action?.type === 'BLOCK' && policy.source.zoneId === externalId &&
    Boolean(policy.destination?.zoneId) && policy.destination.zoneId !== externalId &&
    sameSet(policy.connectionStateFilter, ['NEW']) && (ip || region);
}

function samePolicy(a, b) {
  const x = a?.source?.trafficFilter;
  const y = b?.source?.trafficFilter;
  return a?.action?.type === b.action.type && a.source?.zoneId === b.source.zoneId && a.destination?.zoneId === b.destination.zoneId &&
    !a.destination.trafficFilter && a.ipProtocolScope?.ipVersion === b.ipProtocolScope.ipVersion &&
    sameSet(a.connectionStateFilter, b.connectionStateFilter) && x?.type === y.type &&
    (y.type === 'REGION' ? sameSet(x.regionFilter?.regions, y.regionFilter.regions) :
      x.ipAddressFilter?.trafficMatchingListId === y.ipAddressFilter.trafficMatchingListId &&
      x.ipAddressFilter?.matchOpposite === false);
}

// connection is { url, apiKey, site, verifyTls } or null without an API key.
// skip(ip) is true for the home's own external addresses.
export function createAutoblock(database, { config, error = null, connection = null, geolocate = () => ({}), skip = () => false,
  isPublic = publicIP, now = Date.now }) {
  database.exec('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
  const readSetting = database.prepare("SELECT value FROM settings WHERE key = 'autoblock'");
  const writeSetting = database.prepare("INSERT INTO settings (key, value) VALUES ('autoblock', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value");
  // Only inbound traffic counts: a blocked outbound flow says something about a device at home, not about an attacker.
  const hostile = database.prepare([
    'SELECT COALESCE(peer, source) AS address, SUM(hits) AS count, SUM((kind = \'ips\') * hits) AS ips,',
    'MAX(country) AS country, MAX(ts) AS last FROM events',
    "WHERE ts >= ? AND direction = 'inbound' AND (kind = 'ips' OR action = 'blocked')",
    'GROUP BY COALESCE(peer, source) HAVING SUM(hits) >= ? ORDER BY ips DESC, count DESC, address LIMIT 10000',
  ].join(' '));

  let stored = {};
  try {
    stored = JSON.parse(readSetting.get()?.value ?? '{}') ?? {};
  } catch { /* unreadable settings mean everything off */ }
  const settings = {
    attackers: stored.attackers === true,
    countries: stored.countries === true,
    allow: null,
    // True while policies may exist in UniFi, so they are also removed after a restart or a failed attempt.
    applied: stored.applied === true,
  };
  try {
    settings.allow = Array.isArray(stored.allow) ? countryCodes(stored.allow) : null;
  } catch { /* fall back to the default list */ }
  const remember = () => writeSetting.run(JSON.stringify(settings));
  const allowed = () => settings.allow ?? config.allow;
  const active = () => ({
    attackers: Boolean(connection) && !config.locked && settings.attackers,
    countries: Boolean(connection) && !config.locked && settings.countries,
  });

  const status = { lastSync: null, lastOk: null, lastError: error, warning: null, listed: 0, blockedCountries: [], policies: 0, paused: 0 };

  function candidates() {
    const attackers = [];
    const perCountry = new Map();
    for (const row of hostile.all(now() - config.days * day, config.minHits)) {
      if (isIP(row.address) !== 4 || !isPublic(row.address) || skip(row.address)) continue;
      const country = geolocate(row.address)?.country ?? row.country;
      // An address with unknown location could be Swedish, so it is left alone too.
      if (!country || country === home) continue;
      if (attackers.length < config.max) attackers.push({ ...row, country });
      const entry = perCountry.get(country) ?? { country, addresses: 0, count: 0 };
      entry.addresses++;
      entry.count += row.count;
      perCountry.set(country, entry);
    }
    const rows = [...perCountry.values()].filter(row => /^[A-Z]{2}$/.test(row.country) && row.addresses >= config.countryMin)
      .sort((a, b) => b.addresses - a.addresses || b.count - a.count);
    const allow = allowed();
    return {
      attackers,
      countries: rows.filter(row => !allow.includes(row.country)),
      spared: rows.filter(row => allow.includes(row.country)),
    };
  }

  async function run() {
    const wanted = active();
    if (!connection) return;
    if (!wanted.attackers && !wanted.countries && !settings.applied) return;
    status.lastSync = now();
    status.warning = null;
    const base = new URL(connection.url);
    const options = { timeoutMs: 15_000, ...connection };
    const request = (method, path, body) => call(method, new URL('/proxy/network/integration/v1' + path, base), body, options);
    try {
      const site = '/sites/' + encodeURIComponent(await unifiSiteId(connection.url, connection.site, options));
      async function everything(path) {
        const items = [];
        for (;;) {
          const page = await request('GET', site + path + '?offset=' + items.length + '&limit=200');
          if (!Array.isArray(page?.data)) throw new Error('UniFi svarade oväntat på ' + path);
          items.push(...page.data);
          if (!page.data.length || items.length >= (page.totalCount ?? 0)) return items;
        }
      }
      const remove = policy => request('DELETE', site + '/firewall/policies/' + encodeURIComponent(policy.id));
      const own = (await everything('/firewall/policies')).filter(policy =>
        policy.description === marker && String(policy.name).startsWith(prefix));

      if (!wanted.attackers && !wanted.countries) {
        for (const policy of own) await remove(policy);
        settings.applied = false;
        remember();
        Object.assign(status, { listed: 0, blockedCountries: [], policies: 0, paused: 0, lastOk: now(), lastError: null });
        return;
      }

      const zones = await everything('/firewall/zones');
      const external = zones.find(zone => String(zone.name).toLowerCase() === 'external');
      if (!external) throw new Error('Hittar inte zonen External i UniFi. Inget ändrades.');
      const targets = zones.filter(zone => zone.id !== external.id &&
        (String(zone.name).toLowerCase() === 'gateway' || zone.networkIds?.length));
      if (!targets.length) throw new Error('Hittar inga zoner att skydda i UniFi. Inget ändrades.');

      const picked = candidates();
      settings.applied = true;
      remember();

      let listId = null;
      if (wanted.attackers) {
        const addresses = picked.attackers.length ? picked.attackers.map(row => row.address) : [placeholder];
        const body = { type: 'IPV4_ADDRESSES', name: listName, items: addresses.map(value => ({ type: 'IP_ADDRESS', value })) };
        const current = (await everything('/traffic-matching-lists')).find(list => list.name === listName && list.type === body.type);
        if (!current) listId = (await request('POST', site + '/traffic-matching-lists', body))?.id;
        else {
          listId = current.id;
          if (!sameSet((current.items ?? []).map(item => item.value), addresses)) {
            await request('PUT', site + '/traffic-matching-lists/' + encodeURIComponent(listId), body);
          }
        }
        if (!listId) throw new Error('UniFi skapade ingen IP-lista. Inga regler ändrades.');
      }

      const desired = [];
      const regions = picked.countries.map(row => row.country);
      for (const zone of targets) {
        const add = (name, trafficFilter) => desired.push({
          enabled: true, name: prefix + name + ' → ' + zone.name, description: marker, action: { type: 'BLOCK' },
          source: { zoneId: external.id, trafficFilter }, destination: { zoneId: zone.id },
          ipProtocolScope: { ipVersion: 'IPV4' }, connectionStateFilter: ['NEW'], loggingEnabled: false,
        });
        if (wanted.attackers) add('angripare', { type: 'IP_ADDRESS',
          ipAddressFilter: { type: 'TRAFFIC_MATCHING_LIST', trafficMatchingListId: listId, matchOpposite: false } });
        if (wanted.countries && regions.length) add('länder', { type: 'REGION', regionFilter: { regions } });
      }

      // Saves the policy and checks what UniFi really stored. Anything unexpected is removed at once.
      const store = async (method, path, body) => {
        if (!safePolicy(body, external.id)) throw new Error('En regel stoppades av säkerhetskontrollen: ' + body.name);
        const saved = await request(method, site + path, body);
        if (safePolicy(saved, external.id) && samePolicy(saved, body)) return saved;
        if (saved?.id) await remove(saved);
        throw new Error('UniFi sparade regeln "' + body.name + '" på ett oväntat sätt, så den togs bort.');
      };

      const kept = new Map();
      for (const policy of own) {
        if (!kept.has(policy.name) && desired.some(body => body.name === policy.name)) kept.set(policy.name, policy);
        else await remove(policy);
      }
      let paused = 0;
      for (const body of desired) {
        const current = kept.get(body.name);
        if (current) {
          // Someone who pauses the policy in UniFi wants it paused; it is not switched on again behind their back.
          if (!current.enabled) paused++;
          if (!samePolicy(current, body)) {
            await store('PUT', '/firewall/policies/' + encodeURIComponent(current.id), { ...body, enabled: current.enabled === true });
          }
          continue;
        }
        const created = await store('POST', '/firewall/policies', { ...body, enabled: false });
        if (!created.id) throw new Error('UniFi gav ingen identitet för regeln "' + body.name + '".');
        try {
          // First in its zone pair, so an own "allow" rule for a port forward does not let the attacker in before it.
          await toFront(request, site, external.id, body.destination.zoneId, created.id);
        } catch (failure) {
          status.warning = 'Regeln skapades men kunde inte läggas först i UniFi: ' + failure.message;
        }
        try {
          await store('PUT', '/firewall/policies/' + encodeURIComponent(created.id), body);
        } catch (failure) {
          // Leave no half-made policy behind; the next round starts over.
          await remove(created).catch(() => {});
          throw failure;
        }
      }
      Object.assign(status, {
        listed: wanted.attackers ? picked.attackers.length : 0, blockedCountries: wanted.countries ? regions : [],
        policies: desired.length, paused, lastOk: now(), lastError: null,
      });
    } catch (failure) {
      status.lastError = failure.message;
    }
  }

  // One round at a time; a switch flipped during a round gets its own round afterwards.
  let queue = Promise.resolve();
  const sync = () => (queue = queue.then(run));

  function update(change) {
    if (change === null || typeof change !== 'object' || Array.isArray(change)) throw new Error('Ogiltig inställning.');
    const next = {};
    for (const key of ['attackers', 'countries']) {
      if (change[key] === undefined) continue;
      if (typeof change[key] !== 'boolean') throw new Error('Ogiltig inställning.');
      if (change[key] && config.locked) throw new Error(error ?? 'Spärren är låst med AUTOBLOCK=0.');
      if (change[key] && !connection) throw new Error('UniFi API-nyckel saknas (UNIFI_API_KEY).');
      next[key] = change[key];
    }
    if (change.allow !== undefined) next.allow = countryCodes(change.allow);
    Object.assign(settings, next);
    remember();
  }

  function view() {
    const picked = candidates();
    return {
      available: Boolean(connection), locked: config.locked, active: active(),
      settings: { attackers: settings.attackers, countries: settings.countries, allow: allowed() },
      rules: { minHits: config.minHits, days: config.days, max: config.max, countryMin: config.countryMin },
      // applied stays true while an earlier switch-off has not reached UniFi yet.
      status: { ...status, applied: settings.applied }, ...picked,
    };
  }
  return { sync, update, view, candidates, status: () => ({ ...active(), ...status, applied: settings.applied }) };
}

async function toFront(request, site, source, destination, id) {
  const path = site + '/firewall/policies/ordering?sourceFirewallZoneId=' + encodeURIComponent(source) +
    '&destinationFirewallZoneId=' + encodeURIComponent(destination);
  const order = (await request('GET', path))?.orderedFirewallPolicyIds;
  if (!Array.isArray(order?.beforeSystemDefined) || !Array.isArray(order?.afterSystemDefined)) throw new Error('oväntat svar om ordningen');
  if (order.beforeSystemDefined[0] === id) return;
  await request('PUT', path, { orderedFirewallPolicyIds: {
    beforeSystemDefined: [id, ...order.beforeSystemDefined.filter(other => other !== id)],
    afterSystemDefined: order.afterSystemDefined.filter(other => other !== id),
  } });
}
