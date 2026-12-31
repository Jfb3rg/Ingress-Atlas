import { createSocket } from 'node:dgram';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { classifyFlow, ipList, parseUniFi } from './unifi.mjs';
import { ipfixDecoder } from './ipfix.mjs';
import { openStore } from './store.mjs';
import { seenTable, unifiClients, unifiPoller } from './unifi-api.mjs';
import { createToplists } from './toplists.mjs';
import { createTrends } from './trends.mjs';
import { openDevices } from './devices.mjs';
import { createHostDetails } from './host.mjs';
import { createNotifier, safeNotifyConfig } from './notify.mjs';
import { createAutoblock, safeAutoblockConfig } from './autoblock.mjs';
import { createAuth } from './auth.mjs';
import { createCrowdsec, createCrowdsecView, safeCrowdsecConfig } from './crowdsec.mjs';

const env = process.env;
const demo = env.DEMO_MODE === '1';
const data = env.DATA_DIR ?? './data';
const gateway = env.GATEWAY_IP ?? '';
const udpPort = Number(env.SYSLOG_PORT ?? 5514);
const ipfixPort = Number(env.IPFIX_PORT ?? 2055);
const webPort = Number(env.WEB_PORT ?? 8080);
const version = env.APP_VERSION || 'dev';
const pageSize = 20;
const maxPage = 500;
const days = Number(env.RETENTION_DAYS ?? 30);
const flowDetailHours = Number(env.FLOW_DETAIL_HOURS ?? 24);
const unifiKey = env.UNIFI_API_KEY?.trim() ?? '';
const unifiSeconds = Number(env.UNIFI_POLL_SECONDS ?? 60);
const home = [Number(env.HOME_LON ?? 15), Number(env.HOME_LAT ?? 62)];
if (!demo && isIP(gateway) !== 4) throw new Error('Ange routerns IPv4-adress i GATEWAY_IP.');
if (!Number.isInteger(days) || days < 1 || days > 365) throw new Error('RETENTION_DAYS måste vara 1–365.');
if (!Number.isInteger(flowDetailHours) || flowDetailHours < 1 || flowDetailHours > 8760) {
  throw new Error('FLOW_DETAIL_HOURS måste vara 1–8760.');
}
if (!Number.isInteger(unifiSeconds) || unifiSeconds < 10 || unifiSeconds > 3600) {
  throw new Error('UNIFI_POLL_SECONDS måste vara 10–3600.');
}
if (!home.every(Number.isFinite) || Math.abs(home[0]) > 180 || Math.abs(home[1]) > 90) {
  throw new Error('HOME_LON/HOME_LAT ligger utanför kartan.');
}
// Push notifications stay off in demo mode so example events never reach a phone.
// A bad ntfy setting only turns notifications off; it never stops the app.
const ntfy = demo ? { config: null, error: null } : safeNotifyConfig(env);
// Device names are looked up lazily, since the device table is opened after the notifier.
const notifier = createNotifier(ntfy.config, { error: ntfy.error, nameOf: ip => devices?.nameOf(ip) ?? null });
const options = {
  excluded: ipList(env.EXCLUDED_IPS),
  destinations: ipList(env.WAN_DESTINATIONS),
  wanInterfaces: new Set((env.WAN_INTERFACES ?? '').split(',').map(item => item.trim()).filter(Boolean)),
};

// Names the panel may be opened with, besides IP addresses and localhost. Without this check a web page elsewhere could
// point its own name at this server (DNS rebinding) and read or change the panel through a browser on the home network.
const allowedHosts = new Set(['localhost', ...(env.ALLOWED_HOSTS ?? '').split(/[\s,;]+/)
  .map(name => name.toLowerCase().replace(/^https?:\/\//, '').replace(/[:/].*$/, '')).filter(Boolean)]);
function knownHost(header) {
  const name = String(header ?? '').toLowerCase().replace(/:\d+$/, '');
  return allowedHosts.has(name) || isIP(name.replace(/^\[(.*)\]$/, '$1')) !== 0;
}

const assets = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/login', ['login.html', 'text/html; charset=utf-8']],
  ['/login.js', ['login.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/theme.js', ['theme.js', 'text/javascript; charset=utf-8']],
  ['/toplists.js', ['toplists.js', 'text/javascript; charset=utf-8']],
  ['/host.js', ['host.js', 'text/javascript; charset=utf-8']],
  ['/trends.js', ['trends.js', 'text/javascript; charset=utf-8']],
  ['/autoblock.js', ['autoblock.js', 'text/javascript; charset=utf-8']],
  ['/crowdsec.js', ['crowdsec.js', 'text/javascript; charset=utf-8']],
  ['/fold.js', ['fold.js', 'text/javascript; charset=utf-8']],
  ['/world.svg', ['world.svg', 'image/svg+xml']],
  ['/country-labels.json', ['country-labels.json', 'application/json; charset=utf-8']],
  ['/icon.svg', ['icon.svg', 'image/svg+xml']],
].map(([url, [name, type]]) => [url, [readFileSync(new URL('./public/' + name, import.meta.url)), type]]));

if (!demo) mkdirSync(data, { recursive: true });
const store = openStore(demo ? ':memory:' : join(data, 'atlas.sqlite'), { retentionDays: days, flowDetailHours });
const { database } = store;
const auth = createAuth(database, env);
const devices = openDevices(database, {
  names: env.DEVICE_NAMES ?? '',
  // The geo folder is the one Unraid maps to appdata, so the names file can be edited there.
  file: env.DEVICE_NAMES_FILE ?? (demo ? null : join(env.GEO_DIR ?? data, 'devices.txt')),
});
// Remembers which UniFi flows are already counted; also pruned when the API key is removed later.
const unifiSeen = seenTable(database, days);
const scope = "ts >= ? AND (? = 'all' OR action = ?)";
const remote = 'COALESCE(peer, source)';
const stats = database.prepare([
  'SELECT COALESCE(SUM(hits), 0) AS count, COUNT(DISTINCT ' + remote + ') AS sources, COUNT(DISTINCT country) AS countries,',
  "COALESCE(SUM((action = 'blocked') * hits), 0) AS blocked, COALESCE(SUM((action = 'allowed') * hits), 0) AS allowed,",
  "COALESCE(SUM((action = 'unknown') * hits), 0) AS unknown, COALESCE(SUM((kind = 'ips') * hits), 0) AS ips,",
  "COALESCE(SUM((kind = 'flow') * hits), 0) AS flows",
  'FROM events WHERE ' + scope,
].join(' '));
const latest = database.prepare('SELECT *, ' + remote + ' AS remote FROM events WHERE ' + scope +
  ' ORDER BY ts DESC, id DESC LIMIT ' + pageSize + ' OFFSET ?');
const rows = database.prepare('SELECT COUNT(*) AS rows FROM events WHERE ' + scope);
const mapped = database.prepare([
  'WITH recent AS (SELECT id, ' + remote + ' AS remote, kind, action, direction FROM events WHERE ' +
  scope + ' ORDER BY ts DESC, id DESC LIMIT 800),',
  'representative AS (SELECT MAX(id) AS id FROM recent GROUP BY remote, kind, action, direction',
  'ORDER BY id DESC LIMIT 70)',
  'SELECT events.*, ' + remote + ' AS remote FROM representative JOIN events USING (id) ORDER BY events.ts DESC, events.id DESC',
].join(' '));
const mostRecent = database.prepare('SELECT MAX(ts) AS time FROM events');
const ranking = Object.fromEntries(Object.entries({country: 'country', port: 'port', source: remote}).map(([id, field]) => [
  id,
  database.prepare('SELECT ' + field + ' AS label, SUM(hits) AS count FROM events WHERE ' + scope + ' AND ' +
    field + ' IS NOT NULL GROUP BY ' + field + ' ORDER BY count DESC, label LIMIT 6'),
]));
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, () => {
    store.close();
    process.exit(0);
  });
}

const geoDir = env.GEO_DIR ?? data;
let cityDb;
let asnDb;
let geoSource = null;
let asnSource = null;
async function loadGeo() {
  const maxmindCity = join(geoDir, 'GeoLite2-City.mmdb');
  const builtinCity = env.BUILTIN_GEO_DB ?? '/app/geo/dbip-city.mmdb';
  const maxmindAsn = join(geoDir, 'GeoLite2-ASN.mmdb');
  const builtinAsn = env.BUILTIN_ASN_DB ?? '/app/geo/dbip-asn.mmdb';
  const city = [maxmindCity, builtinCity].find(existsSync);
  const asn = [maxmindAsn, builtinAsn].find(existsSync);
  if (!city && !asn) return;
  const { open } = await import('maxmind');
  if (city) {
    cityDb = await open(city);
    geoSource = city === maxmindCity ? 'maxmind' : 'db-ip';
  }
  if (asn) {
    asnDb = await open(asn);
    asnSource = asn === maxmindAsn ? 'maxmind' : 'db-ip';
  }
}
if (!demo) await loadGeo();

// CrowdSec decisions from its Local API, when a bouncer key is configured. Off in demo mode, which shows examples.
const crowdsecSettings = demo ? { config: null, error: null } : safeCrowdsecConfig(env);
const crowdsec = createCrowdsec(crowdsecSettings.config, { error: crowdsecSettings.error, geolocate: ip => geolocate(ip) });
if (crowdsecSettings.config) {
  const pollCrowdsec = () => crowdsec.poll().then(status => {
    if (status.lastError) console.error('CrowdSec:', status.lastError);
  });
  pollCrowdsec();
  setInterval(pollCrowdsec, crowdsecSettings.config.pollSeconds * 1000).unref();
  console.log('CrowdSec ' + crowdsecSettings.config.url + ' var ' + crowdsecSettings.config.pollSeconds + ' s');
}

function save(event, ts, geo) {
  store.save(event, ts, geo);
  notifier.observe(event, geo, ts);
}
function geolocate(source) {
  const city = cityDb?.get(source);
  const country = city?.country;
  return {
    country: country?.iso_code,
    city: city?.city?.names?.en,
    network: networkName(source),
    lon: city?.location?.longitude,
    lat: city?.location?.latitude,
  };
}
function networkName(address) {
  const entry = asnDb?.get(address);
  return entry?.autonomous_system_organization ?? entry?.autonomousSystemOrganization ?? null;
}

function enrich(event) {
  const geo = event.lat == null || event.lon == null ? geolocate(event.remote) : null;
  const local = event.direction === 'outbound' ? event.source : event.destination;
  return {
    ...event,
    local,
    deviceName: devices.nameOf(local),
    network: event.network ?? geo?.network ?? networkName(event.remote),
    city: event.city ?? geo?.city ?? null,
    country: event.country ?? geo?.country ?? null,
    lat: event.lat ?? geo?.lat ?? null,
    lon: event.lon ?? geo?.lon ?? null,
  };
}
const demoPlaces = [
  ['203.0.113.22', 'US', 'New York', -74, 40.7, 443],
  ['203.0.113.34', 'BR', 'São Paulo', -46.6, -23.5, 22],
  ['198.51.100.71', 'JP', 'Tokyo', 139.7, 35.7, 3389],
  ['192.0.2.91', 'SG', 'Singapore', 103.8, 1.35, 8443],
  ['198.51.100.52', 'DE', 'Frankfurt', 8.68, 50.1, 80],
  ['192.0.2.21', 'CA', 'Toronto', -79.4, 43.7, 443],
  ['203.0.113.95', 'ZA', 'Kapstaden', 18.4, -33.9, 22],
];
const demoClients = [
  ['192.168.1.20', 'Laptop'], ['192.168.1.31', 'Mobil'], ['192.168.1.42', 'Vardagsrums-TV'], ['192.168.1.57', 'NAS'],
];
function example(i, ts) {
  const [source, country, city, lon, lat, port] = demoPlaces[(i * 3 + Math.floor(i / 11)) % demoPlaces.length];
  const action = i % 9 === 0 || i % 4 === 1 ? 'blocked' : i % 4 === 2 ? 'unknown' : 'allowed';
  const kind = i % 9 === 0 ? 'ips' : action === 'unknown' ? 'flow' : 'firewall';
  const direction = action === 'blocked' ? 'inbound' : 'outbound';
  const [client, name] = demoClients[i % demoClients.length];
  devices.remember(client, name);
  // Example flows carry byte counts; the NAS uploads a lot, the TV mostly downloads.
  const volume = action === 'blocked' ? {} : {
    upload: (client === '192.168.1.57' ? 90_000_000 : 400_000) + (i % 7) * 35_000,
    download: (client === '192.168.1.42' ? 160_000_000 : 3_000_000) + (i % 5) * 220_000,
  };
  save({ source: direction === 'inbound' ? source : client, destination: direction === 'inbound' ? client : source,
    peer: source, action, direction, protocol: 'TCP', port, kind,
    label: kind === 'ips' ? 'Exempel på IPS-signatur' : null, ...volume },
  ts, { country, city, lon, lat, network: 'Exempelnät' });
}
let received = 0;
let stored = 0;
// The ten latest firewall-like syslog lines the parser could not read, kept in memory only, for /debug/syslog.
const unparsed = [];
let lastSeen = null;
let flowPackets = 0;
let flowEvents = 0;
let lastFlow = null;
if (demo) {
  const now = Date.now();
  for (let i = 0; i < 245; i++) example(i, now - (i < 45 ? i * 18_000 : 810_000 + (i - 45) * 405_000));
  // Older example history, so the trends have a previous week to compare with.
  for (let i = 0; i < 700; i++) example(245 + i, now - 86_400_000 - Math.floor((i / 700) ** 1.15 * 28 * 86_400_000));
  let i = 945;
  store.flush();
  crowdsec.status.enabled = true;
  crowdsec.load([
    { origin: 'crowdsec', scenario: 'crowdsecurity/http-probing', scope: 'Ip', value: '203.0.113.22', country: 'US', duration: '3h12m', type: 'ban' },
    { origin: 'crowdsec', scenario: 'crowdsecurity/ssh-bf', scope: 'Ip', value: '203.0.113.34', country: 'BR', duration: '1h40m', type: 'ban' },
    { origin: 'crowdsec', scenario: 'crowdsecurity/http-crawl-non_statics', scope: 'Ip', value: '192.0.2.200', country: 'NL', duration: '2h5m', type: 'ban' },
    { origin: 'cscli', scenario: 'manuell spärr', scope: 'Ip', value: '198.51.100.200', country: 'RU', duration: '160h', type: 'ban' },
    { origin: 'CAPI', scenario: 'crowdsecurity/ssh-bf', scope: 'Ip', value: '198.51.100.71', country: 'JP', duration: '150h', type: 'ban' },
    { origin: 'CAPI', scenario: 'crowdsecurity/http-cve', scope: 'Ip', value: '192.0.2.91', country: 'SG', duration: '120h', type: 'ban' },
    { origin: 'CAPI', scenario: 'crowdsecurity/http-probing', scope: 'Ip', value: '198.51.100.9', country: 'CN', duration: '100h', type: 'ban' },
    { origin: 'lists', scenario: 'lists:firehol_cybercrime', scope: 'Ip', value: '192.0.2.77', country: 'VN', duration: '20h', type: 'ban' },
  ], now);
  crowdsec.status.lastOk = now;
  setInterval(() => example(i++, Date.now()), 8500).unref();
} else {
  const udp = createSocket('udp4');
  udp.on('message', (message, sender) => {
    if (sender.address !== gateway) return;
    received++;
    lastSeen = Date.now();
    // Bound accepted work and never retain the original syslog message.
    for (const line of message.toString('utf8', 0, 16384).split(/\r?\n/).slice(0, 16)) {
      const event = parseUniFi(line, options);
      if (!event) {
        // Only keep lines with traffic addresses, so system chatter and routing notices do not push them out.
        if (/\b(?:src|dst)=[\da-f:.]+/i.test(line)) unparsed.unshift({ time: lastSeen, line: line.slice(0, 2000) });
        unparsed.length = Math.min(unparsed.length, 10);
        continue;
      }
      save(event, lastSeen, geolocate(event.peer));
      if (event.device) devices.remember(event.direction === 'outbound' ? event.source : event.destination, event.device);
      stored++;
    }
  });
  udp.on('error', error => {
    console.error('Syslog:', error.message);
    process.exit(1);
  });
  await new Promise(resolve => udp.bind(udpPort, '0.0.0.0', resolve));
  console.log('Syslog UDP ' + udpPort + ' från ' + gateway);

  const decode = ipfixDecoder();
  const flow = createSocket('udp4');
  flow.on('message', (message, sender) => {
    if (sender.address !== gateway) return;
    flowPackets++;
    lastFlow = Date.now();
    const events = decode(message, sender.port);
    for (const raw of events) {
      const event = classifyFlow(raw, options);
      if (!event) continue;
      save(event, lastFlow, geolocate(event.peer));
      flowEvents++;
    }
  });
  flow.on('error', error => {
    console.error('IPFIX:', error.message);
    process.exit(1);
  });
  await new Promise(resolve => flow.bind(ipfixPort, '0.0.0.0', resolve));
  console.log('IPFIX UDP ' + ipfixPort + ' från ' + gateway);
}

// Blocked traffic straight from the UniFi Network application, when an API key is configured.
let unifiApi = null;
let unifiNames = null;
const connection = !demo && unifiKey ? {
  url: env.UNIFI_URL?.trim() || 'https://' + gateway,
  apiKey: unifiKey,
  site: env.UNIFI_SITE?.trim() || 'default',
  verifyTls: env.UNIFI_VERIFY_TLS === '1',
} : null;
if (connection) {
  unifiApi = unifiPoller({
    ...connection,
    backfillMs: days * 86_400_000,
    pauseMs: 250,
    seen: unifiSeen,
    onEvent(raw, ts, hits) {
      const event = classifyFlow(raw, options);
      if (!event) return false;
      save({ ...event, hits }, ts, geolocate(event.peer));
      return true;
    },
  });
  const pollUniFi = () => unifiApi.poll().then(status => {
    if (status.lastError) console.error('UniFi API:', status.lastError);
  });
  pollUniFi();
  setInterval(pollUniFi, unifiSeconds * 1000).unref();
  console.log('UniFi API var ' + unifiSeconds + ' s');

  // Device names from UniFi's client list, so local addresses get names without a devices.txt.
  unifiNames = unifiClients({
    ...connection,
    onName: (ip, name, now) => devices.remember(ip, name, now, { source: 'unifi' }),
  });
  const pollNames = () => unifiNames.poll().then(status => {
    if (status.lastError) console.error('UniFi klientnamn:', status.lastError);
  });
  pollNames();
  setInterval(pollNames, 10 * 60_000).unref();
}

// Blocks the worst attackers in the gateway's firewall. Off until it is switched on in the panel.
const autoblockSettings = safeAutoblockConfig(env);
const autoblock = createAutoblock(database, {
  ...autoblockSettings, connection, geolocate,
  // The example addresses come from ranges reserved for documentation.
  ...(demo ? { isPublic: () => true } : {}),
  skip: ip => options.excluded(ip) || options.destinations(ip),
});
const syncAutoblock = async () => {
  store.flush();
  await autoblock.sync();
  const { lastError } = autoblock.status();
  if (connection && lastError) console.error('Automatisk spärr:', lastError);
};
if (connection) {
  // The first round waits a little, so blocks fetched from UniFi at start are stored first.
  setTimeout(syncAutoblock, 20_000).unref();
  setInterval(syncAutoblock, 5 * 60_000).unref();
}
const autoblockView = () => ({ demo, ...autoblock.view() });

function unifiStatus() {
  if (!unifiApi) return { enabled: false };
  const { sample, skippedSample, ...status } = unifiApi.status;
  const { sample: clientSample, ...clients } = unifiNames.status;
  return { ...status, clients };
}
const day = 86_400_000;
const windows = { '15m': 900_000, '1h': 3_600_000, '24h': day, '7d': 7 * day, '14d': 14 * day, '30d': 30 * day };
const actions = new Set(['all', 'allowed', 'blocked', 'unknown']);
const overviews = new Map();

function overview(period, action, page) {
  const key = period + ':' + action + ':' + page;
  const window = windows[period];
  const now = Date.now();
  const cached = overviews.get(key);
  if (cached && cached.until > now) return cached.value;

  const since = now - window;
  const query = [since, action, action];
  const rankings = Object.fromEntries(Object.entries(ranking).map(([field, dbQuery]) => [field, dbQuery.all(...query)]));
  rankings.source = rankings.source.map(row => ({ ...row, network: networkName(row.label) }));
  const value = {
    totals: stats.get(since, 'all', 'all'),
    events: latest.all(...query, (page - 1) * pageSize).map(enrich),
    page,
    pageSize,
    eventRows: rows.get(...query).rows,
    points: mapped.all(...query).map(enrich).filter(event => event.lat !== null && event.lon !== null),
    rankings,
  };
  // Pages beyond the first are cached too, so drop expired entries before the cache can grow large.
  if (overviews.size >= 200) sweep(overviews, now);
  overviews.set(key, { value, until: now + (window > day ? 45_000 : window === day ? 15_000 : period === '1h' ? 3_000 : 0) });
  return value;
}

const hostile = createToplists(database, { networkName });
const toplistCache = new Map();
function toplists(period) {
  const now = Date.now();
  const cached = toplistCache.get(period);
  if (cached && cached.until > now) return cached.value;
  const value = hostile.toplists(now - windows[period]);
  toplistCache.set(period, { value, until: now + (windows[period] > day ? 60_000 : 10_000) });
  return value;
}

const trendSource = createTrends(database, { retentionDays: days });
const trendViews = new Map();
function trends(period, offset) {
  const key = period + ':' + offset;
  const now = Date.now();
  const cached = trendViews.get(key);
  if (cached && cached.until > now) return cached.value;
  const value = trendSource.trends(windows[period], { now, offset });
  if (trendViews.size >= 50) trendViews.delete(trendViews.keys().next().value);
  trendViews.set(key, { value, until: now + (windows[period] > day ? 60_000 : windows[period] === day ? 15_000 : 5_000) });
  return value;
}

const deviceViews = new Map();
function deviceOverview(period, action, sort) {
  const key = period + ':' + action + ':' + sort;
  const now = Date.now();
  const cached = deviceViews.get(key);
  if (cached && cached.until > now) return cached.value;
  const value = devices.summary(now - windows[period], action, sort);
  deviceViews.set(key, { value, until: now + (windows[period] >= day ? 30_000 : 3_000) });
  return value;
}

const crowdsecView = createCrowdsecView(database, crowdsec, { retentionDays: days });
let crowdsecCache = null;
function crowdsecOverview() {
  const now = Date.now();
  if (crowdsecCache && crowdsecCache.until > now) return crowdsecCache.value;
  const value = crowdsecView.view(now);
  crowdsecCache = { value, until: now + 30_000 };
  return value;
}
const crowdsecStatus = () => crowdsec.status;

const hosts = createHostDetails(database, { retentionDays: days, networkName, geolocate, nameOf: ip => devices.nameOf(ip) });
const hostViews = new Map();
function hostDetails(ip, offset) {
  const key = ip + ':' + offset;
  const now = Date.now();
  const cached = hostViews.get(key);
  if (cached && cached.until > now) return cached.value;
  const value = hosts.details(ip, { now, offset });
  // Keep the cache small: a click opens one address at a time.
  if (hostViews.size >= 100) hostViews.delete(hostViews.keys().next().value);
  hostViews.set(key, { value, until: now + 10_000 });
  return value;
}

// Automatic cleanup, once at start and then every hour: expired events, hourly folding of old flows, UniFi dedupe
// rows and device names nobody has seen for a long time. Once a day the database file is also tidied and shrunk.
// Names stay for at least 90 days, so a device that is away for a while keeps its name.
const nameDays = Math.max(days, 90);
const maintenance = { lastRun: null, lastTidy: null, removed: 0, folded: 0, unifiFlows: 0, names: 0,
  vacuumed: false, freedBytes: 0, databaseBytes: null, lastError: null };
function sweep(cache, now) {
  for (const [key, entry] of cache) if (entry.until <= now) cache.delete(key);
}
function maintain(now = Date.now()) {
  try {
    const { removed, folded } = store.compact(now);
    const unifiFlows = Number(unifiSeen.prune(now).changes);
    const names = devices.prune(now - nameDays * day);
    Object.assign(maintenance, { lastRun: now, removed, folded, unifiFlows, names, lastError: null });
    if (!demo && (maintenance.lastTidy === null || now - maintenance.lastTidy >= day)) {
      const { vacuumed, freedBytes } = store.tidy();
      Object.assign(maintenance, { lastTidy: now, vacuumed, freedBytes });
    }
    maintenance.databaseBytes = demo ? null : store.size();
    if (removed + folded + unifiFlows + names) {
      console.log('Underhåll: ' + removed + ' gamla händelser bort, ' + folded + ' flöden ihopslagna per timme, ' +
        unifiFlows + ' UniFi-rader och ' + names + ' enhetsnamn rensade');
    }
  } catch (error) {
    maintenance.lastError = error.message;
    console.error('SQLite-underhåll:', error.message);
  }
  for (const cache of [overviews, toplistCache, deviceViews, hostViews]) sweep(cache, now);
}
maintain();
setInterval(maintain, 3_600_000).unref();

function json(response, value, status = 200) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(value));
}
function page(response, [content, type]) {
  // The start page is either the panel or the login, so the browser must never show an old copy of it.
  response.writeHead(200, { 'Content-Type': type, 'Cache-Control': type.startsWith('text/html') ? 'no-store' : 'no-cache' });
  response.end(content);
}
// Everything the panel can send. A page on another site cannot send JSON here without asking first (CORS), and
// this server never says yes to that.
const posts = new Map([
  ['/api/login', (request, response, body) => {
    const { cookie, status, wait, error } = auth.login(request, body?.password);
    if (wait) response.setHeader('Retry-After', wait);
    if (!cookie) return json(response, { error }, status);
    response.setHeader('Set-Cookie', cookie);
    json(response, { ok: true });
  }],
  ['/api/logout', (request, response) => {
    response.setHeader('Set-Cookie', auth.logout(request));
    json(response, { ok: true });
  }],
  ['/api/autoblock', async (request, response, body) => {
    if (demo) return json(response, { error: 'Går inte att ändra i demoläget.' }, 409);
    try {
      autoblock.update(body);
    } catch (error) {
      return json(response, { error: error.message }, 400);
    }
    await syncAutoblock();
    json(response, autoblockView());
  }],
]);
async function receive(request, response) {
  if (!/^application\/json\b/i.test(request.headers['content-type'] ?? '') ||
    !['same-origin', undefined].includes(request.headers['sec-fetch-site'])) return json(response, { error: 'Ej tillåtet' }, 403);
  if (request.url !== '/api/login' && !auth.allowed(request)) return json(response, { error: 'Logga in först.' }, 401);
  let text = '';
  let body;
  try {
    for await (const chunk of request) {
      text += chunk;
      if (text.length > 10_000) return json(response, { error: 'För stor begäran' }, 413);
    }
    body = JSON.parse(text);
  } catch {
    return json(response, { error: 'Ogiltig begäran' }, 400);
  }
  await posts.get(request.url)(request, response, body);
}
createServer((request, response) => {
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  if (!knownHost(request.headers.host)) {
    return json(response, { error: 'Okänd adress. Öppna panelen med IP-adressen, eller lägg till namnet i ALLOWED_HOSTS.' }, 403);
  }
  if (request.method === 'POST' && posts.has(request.url)) {
    return void receive(request, response).catch(error => {
      console.error(request.url + ':', error.message);
      if (!response.headersSent) json(response, { error: 'Något gick fel' }, 500);
    });
  }
  if (request.method !== 'GET' || !request.url?.startsWith('/')) return json(response, { error: 'Ej tillåtet' }, 405);
  const url = new URL('http://localhost' + request.url);
  const asset = assets.get(url.pathname);
  // Without a login only the files of the page itself (the same as on GitHub) and a bare "ok" for Docker are served.
  if (!auth.allowed(request) && !(url.pathname === '/api/blocklist.txt' && auth.keyAllowed(request, url))) {
    if (url.pathname === '/health') return json(response, { ok: true });
    if (!asset) return json(response, { error: 'Logga in först.' }, 401);
    if (url.pathname === '/') return page(response, assets.get('/login'));
  }
  // Write queued events first so the panel always shows everything received so far.
  if (url.pathname === '/health' || url.pathname.startsWith('/api/')) store.flush();
  const intake = { received, stored, lastSeen, flowPackets, flowEvents, lastFlow };
  if (url.pathname === '/health') {
    return json(response, {
      ok: true, version, revision: env.BUILD_REVISION ?? 'local', demo, geoSource, asnSource,
      retentionDays: days, latestStored: mostRecent.get().time, ...intake, notifications: notifier.status, unifiApi: unifiStatus(),
      crowdsec: crowdsecStatus(), autoblock: autoblock.status(),
      storage: store.status(), login: auth.status, maintenance,
    });
  }
  if (url.pathname === '/debug/syslog') return json(response, { received, stored, unparsed });
  // One raw row from the controller shows which fields this UniFi release sends.
  if (url.pathname === '/debug/unifi') return json(response, {
    ...unifiStatus(), sample: unifiApi?.status.sample ?? null, skippedSample: unifiApi?.status.skippedSample ?? null,
    clientSample: unifiNames?.status.sample ?? null,
  });
  if (url.pathname === '/api/overview') {
    const period = url.searchParams.get('period') ?? '15m';
    const action = url.searchParams.get('action') ?? 'all';
    const page = Number(url.searchParams.get('page') ?? 1);
    if (!Object.hasOwn(windows, period)) return json(response, { error: 'Okänd period' }, 400);
    if (!actions.has(action)) return json(response, { error: 'Okänt trafikfilter' }, 400);
    if (!Number.isInteger(page) || page < 1 || page > maxPage) return json(response, { error: 'Okänd sida' }, 400);
    return json(response, {
      version, demo, login: auth.enabled, geo: demo || Boolean(cityDb), geoSource, asnSource, home,
      latestStored: mostRecent.get().time, retentionDays: days, ...intake, unifiApi: unifiStatus(), ...overview(period, action, page),
    });
  }
  if (url.pathname === '/api/toplists' || url.pathname === '/api/blocklist.txt') {
    const period = url.searchParams.get('period') ?? '24h';
    if (!Object.hasOwn(windows, period)) return json(response, { error: 'Okänd period' }, 400);
    if (url.pathname === '/api/toplists') {
      const lists = toplists(period);
      // Marks the attackers that CrowdSec also blocks right now.
      const attackers = lists.attackers.map(row => {
        const decision = crowdsec.lookup(row.address);
        return decision ? { ...row, crowdsec: { group: decision.group, scenario: decision.scenario, until: decision.until } } : row;
      });
      return json(response, { period, ...lists, attackers });
    }
    response.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store',
      'Content-Disposition': 'inline; filename="ingress-atlas-blocklist-' + period + '.txt"',
    });
    const list = hostile.blocklist(Date.now() - windows[period]);
    return response.end(list.length ? list.join('\n') + '\n' : '');
  }
  if (url.pathname === '/api/trends') {
    const period = url.searchParams.get('period') ?? '24h';
    const offset = Number(url.searchParams.get('tz') ?? 0);
    if (!Object.hasOwn(windows, period)) return json(response, { error: 'Okänd period' }, 400);
    if (!Number.isInteger(offset) || Math.abs(offset) > 14 * 60) return json(response, { error: 'Ogiltig tidszon' }, 400);
    return json(response, { demo, period, retentionDays: days, home, ...trends(period, offset) });
  }
  if (url.pathname === '/api/host') {
    const ip = url.searchParams.get('ip')?.trim() ?? '';
    const offset = Number(url.searchParams.get('tz') ?? 0);
    if (!isIP(ip)) return json(response, { error: 'Ogiltig IP-adress' }, 400);
    if (!Number.isInteger(offset) || Math.abs(offset) > 14 * 60) return json(response, { error: 'Ogiltig tidszon' }, 400);
    const decision = crowdsec.lookup(ip);
    return json(response, { demo, ...hostDetails(ip, offset), crowdsec: decision &&
      { group: decision.group, origin: decision.origin, scenario: decision.scenario, type: decision.type, until: decision.until } });
  }
  if (url.pathname === '/api/autoblock') return json(response, autoblockView());
  if (url.pathname === '/api/crowdsec') {
    const status = crowdsecStatus();
    if (!status.enabled) return json(response, { demo, enabled: false, error: status.lastError });
    return json(response, { demo, enabled: true, retentionDays: days, status, ...crowdsecOverview() });
  }
  if (url.pathname === '/api/devices') {
    const period = url.searchParams.get('period') ?? '15m';
    const action = url.searchParams.get('action') ?? 'all';
    if (!Object.hasOwn(windows, period)) return json(response, { error: 'Okänd period' }, 400);
    const sort = url.searchParams.get('sort') ?? 'events';
    if (!actions.has(action)) return json(response, { error: 'Okänt trafikfilter' }, 400);
    if (sort !== 'events' && sort !== 'data') return json(response, { error: 'Okänd sortering' }, 400);
    return json(response, { demo, sort, devices: deviceOverview(period, action, sort) });
  }
  if (!asset) return json(response, { error: 'Sidan finns inte' }, 404);
  page(response, asset);
}).listen(webPort, '0.0.0.0', () => console.log('Ingress Atlas HTTP ' + webPort));
if (!demo && !auth.enabled) console.log('Panelen är olåst. Välj ett lösenord i ATLAS_PASSWORD.');
if (notifier.status.enabled) {
  console.log('Pushaviseringar via ntfy är på');
  notifier.notify({ title: 'Ingress Atlas är igång', message: 'Version ' + version + '. Pushaviseringar fungerar.', priority: 2, tags: ['white_check_mark'] });
}
