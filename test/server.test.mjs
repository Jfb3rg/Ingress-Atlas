import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createSocket } from 'node:dgram';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';

const serverPath = new URL('../server.mjs', import.meta.url);
const day = 86_400_000;
const running = new Set();
const folders = [];

after(() => {
  for (const child of running) child.kill();
  for (const folder of folders) rmSync(folder, { recursive: true, force: true });
});

function folder() {
  const path = mkdtempSync(join(tmpdir(), 'atlas-test-'));
  folders.push(path);
  return path;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = createServer().once('error', reject).listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

// Runs server.mjs in its own process, without geodata and with UDP on random ports.
async function start(env = {}) {
  const port = await freePort();
  const child = spawn(process.execPath, ['--no-warnings', serverPath.pathname], {
    env: {
      PATH: process.env.PATH,
      WEB_PORT: String(port), SYSLOG_PORT: '0', IPFIX_PORT: '0',
      GEO_DIR: '/nonexistent', BUILTIN_GEO_DB: '/nonexistent', BUILTIN_ASN_DB: '/nonexistent',
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  running.add(child);
  let output = '';
  child.stdout.on('data', chunk => { output += chunk; });
  child.stderr.on('data', chunk => { output += chunk; });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Servern startade inte:\n' + output)), 10_000);
    child.stdout.on('data', () => {
      if (output.includes('Ingress Atlas HTTP')) { clearTimeout(timer); resolve(); }
    });
    child.once('exit', code => { clearTimeout(timer); reject(new Error('Servern avslutades (' + code + '):\n' + output)); });
  });
  const base = 'http://127.0.0.1:' + port;
  return {
    base,
    get: async path => {
      const response = await fetch(base + path);
      return { status: response.status, headers: response.headers, body: await response.json() };
    },
    stop: () => new Promise(resolve => {
      running.delete(child);
      if (child.exitCode !== null) return resolve();
      child.once('exit', resolve);
      child.kill();
    }),
  };
}

function run(env) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, ['--no-warnings', serverPath.pathname], {
      env: { PATH: process.env.PATH, WEB_PORT: '0', SYSLOG_PORT: '0', IPFIX_PORT: '0', ...env },
    });
    let output = '';
    child.stderr.on('data', chunk => { output += chunk; });
    const timer = setTimeout(() => child.kill(), 10_000);
    child.on('exit', code => { clearTimeout(timer); resolve({ code, output }); });
  });
}

const legacySchema = [
  'CREATE TABLE events (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL,',
  'destination TEXT, protocol TEXT, port INTEGER, kind TEXT NOT NULL, label TEXT,',
  'country TEXT, city TEXT, network TEXT, lon REAL, lat REAL);',
].join(' ');
const columns = database => database.prepare('PRAGMA table_info(events)').all().map(row => row.name);

function realServer(dataDir, env = {}) {
  return start({ DATA_DIR: dataDir, GATEWAY_IP: '127.0.0.1', ...env });
}

describe('demoläge (minnesdatabas)', () => {
  let server;
  before(async () => { server = await start({ DEMO_MODE: '1' }); });
  after(() => server.stop());

  test('/health beskriver demoläget', async () => {
    const { status, body } = await server.get('/health');
    assert.equal(status, 200);
    assert.equal(body.ok, true);
    assert.equal(body.demo, true);
    assert.equal(body.retentionDays, 30);
    assert.equal(typeof body.latestStored, 'number');
    assert.equal(body.version, 'dev');
  });

  test('/api/overview returnerar händelser, kartpunkter och topplistor', async () => {
    const { status, headers, body } = await server.get('/api/overview?period=24h');
    assert.equal(status, 200);
    assert.equal(headers.get('cache-control'), 'no-store');
    assert.equal(headers.get('x-content-type-options'), 'nosniff');
    assert.equal(body.demo, true);
    assert.equal(body.geo, true);
    assert.deepEqual(body.home, [15, 62]);

    const { totals } = body;
    assert.ok(totals.count >= 245, 'alla demohändelser ryms inom 24 timmar');
    assert.equal(totals.blocked + totals.allowed + totals.unknown, totals.count);
    assert.equal(totals.sources, 7);
    assert.equal(totals.countries, 7);
    assert.ok(totals.ips > 0 && totals.flows > 0);

    assert.equal(body.events.length, 20);
    assert.equal(body.page, 1);
    assert.equal(body.pageSize, 20);
    assert.ok(body.eventRows >= 245);
    for (let i = 1; i < body.events.length; i++) assert.ok(body.events[i - 1].ts >= body.events[i].ts);
    for (const event of body.events) {
      assert.equal(event.remote, event.peer);
      assert.equal(typeof event.lat, 'number');
      assert.equal(event.network, 'Exempelnät');
    }

    assert.ok(body.points.length > 0 && body.points.length <= 70);
    const groups = body.points.map(point => [point.remote, point.kind, point.action, point.direction].join());
    assert.equal(new Set(groups).size, groups.length, 'en kartpunkt per adress, typ, åtgärd och riktning');

    for (const list of Object.values(body.rankings)) {
      assert.ok(list.length <= 6);
      for (let i = 1; i < list.length; i++) assert.ok(list[i - 1].count >= list[i].count);
    }
    assert.deepEqual(Object.keys(body.rankings).sort(), ['country', 'port', 'source']);
    assert.ok(body.rankings.source.every(row => 'network' in row));
  });

  test('/api/toplists och /api/blocklist.txt visar angripare för perioden', async () => {
    const { status, body } = await server.get('/api/toplists?period=24h');
    assert.equal(status, 200);
    assert.equal(body.period, '24h');
    assert.ok(body.attackers.length > 0 && body.attackers.length <= 25);
    assert.ok(body.attackers.every(row => row.ips + row.blocked > 0));
    assert.ok(body.countries.length > 0 && body.ports.length > 0);
    for (let i = 1; i < body.countries.length; i++) assert.ok(body.countries[i - 1].count >= body.countries[i].count);

    const response = await fetch(server.base + '/api/blocklist.txt?period=24h');
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /^text\/plain/);
    const addresses = (await response.text()).trim().split('\n');
    assert.deepEqual(addresses.slice(0, body.attackers.length), body.attackers.map(row => row.address));

    assert.equal((await server.get('/api/toplists?period=2h')).status, 400);
    assert.equal((await fetch(server.base + '/api/blocklist.txt?period=x')).status, 400);
    assert.equal((await fetch(server.base + '/toplists.js')).status, 200);
    assert.equal((await fetch(server.base + '/fold.js')).status, 200);
  });

  test('/api/trends jämför perioden med perioden innan', async () => {
    const { status, body } = await server.get('/api/trends?period=7d&tz=60');
    assert.equal(status, 200);
    assert.equal(body.period, '7d');
    assert.deepEqual(body.home, [15, 62]);
    assert.equal(body.timeline.length, 7);
    assert.equal(body.comparable, true, 'demohistoriken räcker för att jämföra veckor');
    assert.ok(body.current.hits > 0 && body.previous.hits > 0);
    assert.ok(body.countries.length > 0 && body.countries.every(row => typeof row.lat === 'number' && row.previous !== null));
    assert.equal((await server.get('/api/trends?period=30d')).body.comparable, false);
    assert.equal((await server.get('/api/trends?period=2h')).status, 400);
    assert.equal((await server.get('/api/trends?period=24h&tz=x')).status, 400);
    assert.equal((await fetch(server.base + '/trends.js')).status, 200);
  });

  test('trafikfiltret begränsar listor men inte totalsummor', async () => {
    const all = (await server.get('/api/overview?period=24h')).body;
    const { body } = await server.get('/api/overview?period=24h&action=blocked');
    assert.ok(body.events.length > 0);
    assert.ok(body.events.every(event => event.action === 'blocked'));
    assert.ok(body.points.every(event => event.action === 'blocked'));
    const ranked = body.rankings.port.reduce((sum, row) => sum + row.count, 0);
    assert.equal(ranked, all.totals.blocked);
    assert.equal(body.totals.count, all.totals.count);
  });

  test('senaste händelser delas upp i sidor om 20 rader', async () => {
    const first = (await server.get('/api/overview?period=24h&page=1')).body;
    const second = (await server.get('/api/overview?period=24h&page=2')).body;
    assert.equal(second.page, 2);
    assert.equal(second.events.length, 20);
    // Demo mode adds an event every few seconds, which can shift one row between the two requests.
    const firstIds = new Set(first.events.map(event => event.id));
    assert.ok(second.events.filter(event => firstIds.has(event.id)).length <= 1);
    const last = Math.ceil(first.eventRows / 20);
    const end = (await server.get('/api/overview?period=24h&page=' + last)).body;
    assert.ok(end.events.length >= 1 && end.events.length <= 20);
    assert.equal((await server.get('/api/overview?period=24h&page=' + (last + 1))).body.events.length, 0);
  });

  test('kortare perioder innehåller färre händelser', async () => {
    const short = (await server.get('/api/overview?period=15m')).body;
    const long = (await server.get('/api/overview?period=24h')).body;
    assert.ok(short.totals.count >= 45);
    assert.ok(short.totals.count < long.totals.count);
    assert.ok(short.events.every(event => event.ts >= Date.now() - 900_000 - 5_000));
  });

  test('ogiltiga förfrågningar avvisas', async () => {
    assert.deepEqual(await server.get('/api/overview?period=2h').then(r => [r.status, r.body]),
      [400, { error: 'Okänd period' }]);
    assert.deepEqual(await server.get('/api/overview?action=dropped').then(r => [r.status, r.body]),
      [400, { error: 'Okänt trafikfilter' }]);
    for (const page of ['0', '-1', '1.5', 'x', '501']) {
      assert.deepEqual(await server.get('/api/overview?page=' + page).then(r => [r.status, r.body]),
        [400, { error: 'Okänd sida' }]);
    }
    assert.equal((await server.get('/finns-inte')).status, 404);
    const post = await fetch(server.base + '/api/overview', { method: 'POST' });
    assert.equal(post.status, 405);
  });

  test('/api/devices visar trafik per enhet med namn och länder', async () => {
    const { status, body } = await server.get('/api/devices?period=24h');
    assert.equal(status, 200);
    assert.deepEqual(body.devices.map(device => device.name).sort(), ['Laptop', 'Mobil', 'NAS', 'Vardagsrums-TV']);
    for (const device of body.devices) {
      assert.ok(device.count > 0 && device.countryList.length > 0);
      assert.equal(device.countries, device.countryList.length);
    }
    const blocked = await server.get('/api/devices?period=24h&action=blocked');
    assert.ok(blocked.body.devices.every(device => device.blocked === device.count));
    assert.equal((await server.get('/api/devices?period=2h')).status, 400);
    assert.equal((await server.get('/api/devices?period=24h&sort=bytes')).status, 400);
    const { body: byData } = await server.get('/api/devices?period=24h&sort=data');
    assert.equal(byData.sort, 'data');
    const volume = device => device.upload + device.download;
    assert.ok(volume(byData.devices[0]) > 0, 'exempeldata har datamängd');
    assert.ok(byData.devices.every((device, i, all) => i === 0 || volume(all[i - 1]) >= volume(device)));
    const { body: overview } = await server.get('/api/overview?period=24h');
    assert.ok(overview.events.every(event => event.deviceName && event.local.startsWith('192.168.1.')));
  });

  test('/api/host visar detaljer för en enhet och för en extern IP', async () => {
    const { status, body: device } = await server.get('/api/host?ip=192.168.1.20&tz=60');
    assert.equal(status, 200);
    assert.equal(device.role, 'local');
    assert.equal(device.name, 'Laptop');
    assert.ok(device.count > 0 && device.first <= device.last);
    assert.ok(device.countries.length > 0 && device.partners.length > 0 && device.ports.length > 0);
    assert.equal(device.timeline.length, 30);
    assert.equal(device.timeline.reduce((sum, row) => sum + row.count, 0), device.count);

    const { body: remote } = await server.get('/api/host?ip=' + encodeURIComponent(device.partners[0].address));
    assert.equal(remote.role, 'remote');
    assert.ok(remote.partners.every(row => row.address.startsWith('192.168.1.') && row.name));
    assert.ok(remote.country);

    const { body: attacker } = await server.get('/api/host?ip=198.51.100.71');
    assert.ok(attacker.blocked > 0);
    assert.ok(attacker.signatures.some(row => row.kind === 'ips' && row.label === 'Exempel på IPS-signatur'));

    for (const query of ['', 'ip=', 'ip=inte-en-ip', 'ip=1.2.3.4&tz=x', 'ip=1.2.3.4&tz=9999']) {
      assert.equal((await server.get('/api/host?' + query)).status, 400, query);
    }
  });

  test('statiska filer serveras med säkerhetshuvuden', async () => {
    const response = await fetch(server.base + '/');
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /text\/html/);
    assert.match(response.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  });
});

describe('databas på disk', () => {
  test('/debug/syslog visar de senaste brandväggsraderna som inte kunde tolkas', async () => {
    const probe = createSocket('udp4');
    await new Promise(resolve => probe.bind(0, '127.0.0.1', resolve));
    const syslogPort = probe.address().port;
    await new Promise(resolve => probe.close(resolve));
    const server = await realServer(folder(), { SYSLOG_PORT: String(syslogPort) });
    const sender = createSocket('udp4');
    await new Promise(resolve => sender.send('ucg earlyoom: mem avail\nucg udapi: br0 drops: 0\nucg CEF:0|Ubiquiti|UniFi Network|11|542|Policy-Based Routing Started|1|UNIFIclientIp=192.168.40.1\nucg CEF:0|x src=1.2.3.4 okänd rad 1\nucg kernel: [X] SRC=1.2.3.4 okänd rad 2', syslogPort, '127.0.0.1', resolve));
    sender.close();
    let body;
    for (let i = 0; i < 50 && !body?.received; i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
      ({ body } = await server.get('/debug/syslog'));
    }
    assert.equal(body.received, 1);
    assert.equal(body.stored, 0);
    assert.deepEqual(body.unparsed.map(entry => entry.line), ['ucg kernel: [X] SRC=1.2.3.4 okänd rad 2', 'ucg CEF:0|x src=1.2.3.4 okänd rad 1']);
    await server.stop();
  });
  test('skickar pushavisering via ntfy när ett IPS-larm kommer in', async () => {
    const pushes = [];
    const ntfy = createHttpServer((request, response) => {
      let body = '';
      request.on('data', chunk => { body += chunk; });
      request.on('end', () => { pushes.push(JSON.parse(body)); response.end('{}'); });
    });
    await new Promise(resolve => ntfy.listen(0, '127.0.0.1', resolve));
    const probe = createSocket('udp4');
    await new Promise(resolve => probe.bind(0, '127.0.0.1', resolve));
    const syslogPort = probe.address().port;
    await new Promise(resolve => probe.close(resolve));
    const server = await realServer(folder(), {
      SYSLOG_PORT: String(syslogPort), NTFY_URL: 'http://127.0.0.1:' + ntfy.address().port, NTFY_TOPIC: 'atlas-test',
    });
    try {
      const line = 'Dec 06 00:40:48 Forsberg CEF:0|Ubiquiti|UniFi Network|11.0.104|200|Threat Detected|7|' +
        'proto=TCP dpt=80 act=allowed UNIFIdirection=incoming src=85.217.140.40 dst=192.168.50.9 ' +
        'UNIFIipsSignature=ET SCAN Testsignatur msg=A network intrusion attempt';
      const sender = createSocket('udp4');
      await new Promise(resolve => sender.send(line, syslogPort, '127.0.0.1', resolve));
      sender.close();
      for (let i = 0; i < 50 && pushes.length < 2; i++) await new Promise(resolve => setTimeout(resolve, 50));
      assert.deepEqual(pushes.map(push => push.title), ['Ingress Atlas är igång', 'Hot släpptes igenom: ET SCAN Testsignatur']);
      assert.equal(pushes[1].topic, 'atlas-test');
      const { body } = await server.get('/health');
      assert.equal(body.notifications.enabled, true);
      assert.equal(body.notifications.sent, 2);
    } finally {
      await server.stop();
      ntfy.close();
    }
  });
  test('startar även med felaktigt ntfy-ämne eller ntfy-server som inte svarar', async () => {
    const bad = await realServer(folder(), { NTFY_TOPIC: 'atlas\u2013ä' });
    let { body } = await bad.get('/health');
    assert.equal(body.notifications.enabled, false);
    assert.match(body.notifications.lastError, /NTFY_TOPIC/);
    await bad.stop();
    const offline = await realServer(folder(), { NTFY_TOPIC: 'atlas-exempel-123', NTFY_URL: 'http://127.0.0.1:9' });
    for (let i = 0; i < 50 && !body?.notifications?.failed; i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
      ({ body } = await offline.get('/health'));
    }
    assert.equal(body.notifications.enabled, true);
    assert.equal(body.notifications.failed, 1);
    assert.equal(body.ok, true);
    await offline.stop();
  });
  test('lär sig enhetsnamn från syslog och läser devices.txt', async () => {
    const probe = createSocket('udp4');
    await new Promise(resolve => probe.bind(0, '127.0.0.1', resolve));
    const syslogPort = probe.address().port;
    await new Promise(resolve => probe.close(resolve));
    const dir = folder();
    writeFileSync(join(dir, 'devices.txt'), '192.168.1.50=Skrivare\n');
    const server = await realServer(dir, { SYSLOG_PORT: String(syslogPort), GEO_DIR: dir });
    const head = 'Forsberg CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|';
    const lines = [
      head + 'dst=8.8.8.8 UNIFIsrcClientAlias=Laptop UNIFIsrcClientIp=192.168.1.23 msg=Laptop was blocked from accessing 8.8.8.8 by the X Firewall Policy.',
      head + 'src=192.168.1.50 dst=1.1.1.1 msg=192.168.1.50 was blocked from accessing 1.1.1.1 by the X Firewall Policy.',
    ];
    const sender = createSocket('udp4');
    await new Promise(resolve => sender.send(lines.join('\n'), syslogPort, '127.0.0.1', resolve));
    sender.close();
    let body;
    for (let i = 0; i < 50 && body?.devices?.length !== 2; i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
      ({ body } = await server.get('/api/devices?period=15m'));
    }
    assert.deepEqual(body.devices.map(device => [device.ip, device.name]).sort(),
      [['192.168.1.23', 'Laptop'], ['192.168.1.50', 'Skrivare']]);
    await server.stop();
  });
  test('migrerar en äldre tabell och kan startas igen', async () => {
    const dir = folder();
    const file = join(dir, 'atlas.sqlite');
    const old = new DatabaseSync(file);
    old.exec(legacySchema);
    old.prepare('INSERT INTO events (ts, source, destination, protocol, port, kind) VALUES (?, ?, ?, ?, ?, ?)')
      .run(Date.now() - 60_000, '8.8.8.8', '192.168.1.1', 'TCP', 22, 'firewall');
    old.close();

    let server = await realServer(dir);
    const { body } = await server.get('/api/overview?period=1h');
    assert.equal(body.demo, false);
    assert.equal(body.geo, false);
    assert.equal(body.totals.count, 1);
    assert.equal(body.totals.blocked, 1);
    const [event] = body.events;
    assert.equal(event.action, 'blocked');
    assert.equal(event.direction, 'inbound');
    assert.equal(event.peer, null);
    assert.equal(event.remote, '8.8.8.8');
    assert.deepEqual(body.points, [], 'utan geodata blir det inga kartpunkter');
    await server.stop();

    const database = new DatabaseSync(file);
    assert.deepEqual(columns(database).slice(-6), ['action', 'direction', 'peer', 'hits', 'upload', 'download']);
    database.close();

    server = await realServer(dir);
    assert.equal((await server.get('/api/overview?period=1h')).body.totals.count, 1);
    await server.stop();
  });

  test('skapar en ny databas med alla kolumner', async () => {
    const dir = folder();
    const server = await realServer(join(dir, 'ny'));
    const { body } = await server.get('/health');
    assert.equal(body.latestStored, null);
    await server.stop();
    const database = new DatabaseSync(join(dir, 'ny', 'atlas.sqlite'));
    assert.deepEqual(columns(database), ['id', 'ts', 'source', 'destination', 'protocol', 'port', 'kind', 'label',
      'country', 'city', 'network', 'lon', 'lat', 'action', 'direction', 'peer', 'hits', 'upload', 'download']);
    database.close();
  });

  test('rensar händelser äldre än RETENTION_DAYS vid start', async () => {
    const dir = folder();
    const database = new DatabaseSync(join(dir, 'atlas.sqlite'));
    database.exec(legacySchema);
    const add = database.prepare('INSERT INTO events (ts, source, kind) VALUES (?, ?, ?)');
    const now = Date.now();
    add.run(now - 3 * day, '203.0.113.1', 'firewall');
    add.run(now - 2 * day - 60_000, '203.0.113.2', 'firewall');
    add.run(now - 2 * day + 60_000, '203.0.113.3', 'firewall');
    add.run(now - 3_600_000, '203.0.113.4', 'firewall');
    database.close();

    const server = await realServer(dir, { RETENTION_DAYS: '2' });
    const { body } = await server.get('/health');
    assert.equal(body.retentionDays, 2);
    await server.stop();

    const after = new DatabaseSync(join(dir, 'atlas.sqlite'));
    const left = after.prepare('SELECT source FROM events ORDER BY ts').all().map(row => row.source);
    after.close();
    assert.deepEqual(left, ['203.0.113.3', '203.0.113.4']);
  });

  test('cachar långa perioder men inte de kortaste', async () => {
    const dir = folder();
    const server = await realServer(dir);
    const before = {
      short: (await server.get('/api/overview?period=15m')).body,
      long: (await server.get('/api/overview?period=7d')).body,
    };
    assert.equal(before.short.totals.count, 0);
    assert.equal(before.long.totals.count, 0);

    const database = new DatabaseSync(join(dir, 'atlas.sqlite'));
    database.exec('PRAGMA busy_timeout=3000;');
    const ts = Date.now();
    database.prepare('INSERT INTO events (ts, source, kind, action, direction, peer) VALUES (?, ?, ?, ?, ?, ?)')
      .run(ts, '8.8.8.8', 'firewall', 'allowed', 'outbound', '8.8.8.8');
    database.close();

    const short = (await server.get('/api/overview?period=15m')).body;
    const long = (await server.get('/api/overview?period=7d')).body;
    const filtered = (await server.get('/api/overview?period=7d&action=allowed')).body;
    await server.stop();

    assert.equal(short.totals.count, 1, '15 minuter läses alltid på nytt');
    assert.equal(short.events[0].action, 'allowed');
    assert.equal(long.totals.count, 0, '7 dagar svarar ur cachen');
    assert.equal(long.latestStored, ts, 'latestStored ligger utanför cachen');
    assert.equal(filtered.totals.count, 1, 'varje filter har en egen cachepost');
  });
});

describe('inställningar', () => {
  test('kräver GATEWAY_IP utanför demoläget', async () => {
    const { code, output } = await run({ DATA_DIR: folder() });
    assert.notEqual(code, 0);
    assert.match(output, /GATEWAY_IP/);
  });

  test('avvisar ogiltig lagringstid och hemposition', async () => {
    const retention = await run({ DEMO_MODE: '1', RETENTION_DAYS: '0' });
    assert.notEqual(retention.code, 0);
    assert.match(retention.output, /RETENTION_DAYS/);
    const home = await run({ DEMO_MODE: '1', HOME_LAT: '95' });
    assert.notEqual(home.code, 0);
    assert.match(home.output, /HOME_LON\/HOME_LAT/);
  });
});

describe('UniFi API', () => {
  test('sparar blockerade flöden från UniFi som Blockerat', async () => {
    const { createServer: createHttp } = await import('node:http');
    const controller = createHttp((request, response) => {
      request.resume();
      request.on('end', () => response.end(JSON.stringify({ data: [{
        id: 'f1', time: Date.now() - 5000, action: 'blocked', direction: 'incoming', protocol: 'TCP', count: 7,
        source: { ip: '45.33.32.156' }, destination: { ip: '192.168.1.20', port: 22 },
        policies: [{ type: 'FIREWALL', name: 'Block External' }],
      }] })));
    });
    await new Promise(resolve => controller.listen(0, '127.0.0.1', resolve));
    const dataDir = folder();
    const settings = { UNIFI_API_KEY: 'nyckel', UNIFI_URL: 'http://127.0.0.1:' + controller.address().port };
    let server = await realServer(dataDir, settings);
    try {
      let health;
      for (let i = 0; i < 50; i++) {
        health = (await server.get('/health')).body;
        if (health.unifiApi.lastOk) break;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.equal(health.unifiApi.enabled, true);
      assert.equal(health.unifiApi.blocked, 7);
      assert.equal(health.unifiApi.lastNew, 7);
      const { body } = await server.get('/api/overview?period=1h&action=blocked');
      assert.equal(body.totals.blocked, 7);
      assert.equal(body.events[0].remote, '45.33.32.156');
      assert.equal(body.events[0].label, 'Block External');
      const debug = (await server.get('/debug/unifi')).body;
      assert.equal(debug.sample.id, 'f1');
      assert.equal(JSON.stringify(debug).includes('nyckel'), false);

      // After a restart the same flows are fetched again but must not be counted twice.
      await server.stop();
      server = await realServer(dataDir, settings);
      for (let i = 0; i < 50; i++) {
        health = (await server.get('/health')).body;
        if (health.unifiApi.lastOk) break;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.equal(health.unifiApi.blocked, 0);
      // The status bar must still say that the flow is stored, not that nothing was fetched.
      assert.equal(health.unifiApi.lastNew, 0);
      assert.ok(health.unifiApi.lastKnown >= 1);
      assert.deepEqual(health.unifiApi.stored, { flows: 1, hits: 7 });
      assert.ok(health.unifiApi.started > 0);
      assert.equal((await server.get('/api/overview?period=1h&action=blocked')).body.totals.blocked, 7);
    } finally {
      await server.stop();
      controller.close();
    }
  });
});

function freeUdpPort() {
  return new Promise(resolve => {
    const probe = createSocket('udp4');
    probe.bind(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}
function sendUdp(port, message) {
  const sender = createSocket('udp4');
  return new Promise(resolve => sender.send(message, port, '127.0.0.1', () => { sender.close(); resolve(); }));
}
async function waitFor(read, ready) {
  let value;
  for (let i = 0; i < 60; i++) {
    value = await read();
    if (ready(value)) return value;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  return value;
}
const ipfixWords = (...values) => Buffer.from(values.flatMap(value => [value >> 8, value & 255]));
const ipfixSet = (id, payload) => Buffer.concat([ipfixWords(id, payload.length + 4), payload]);
function ipfixMessage(...sets) {
  const size = sets.reduce((length, part) => length + part.length, 16);
  return Buffer.concat([ipfixWords(10, size, 0, 0, 0, 0, 0, 7), ...sets]);
}

describe('mottagning från routern', () => {
  test('en brandväggsrad via syslog sparas och syns i API:t och /health', async () => {
    const syslogPort = await freeUdpPort();
    const server = await realServer(folder(), { SYSLOG_PORT: String(syslogPort) });
    try {
      await sendUdp(syslogPort, 'Dec 06 10:00:00 ucg CEF:0|Ubiquiti|UniFi Network|11|203|Blocked by Firewall|4|' +
        'src=45.33.32.156 dst=192.168.1.20 dpt=22 proto=TCP UNIFIdirection=incoming');
      const health = await waitFor(async () => (await server.get('/health')).body, body => body.stored === 1);
      assert.equal(health.received, 1);
      assert.equal(health.stored, 1);
      assert.ok(health.lastSeen > 0);
      assert.equal(health.latestStored, health.lastSeen);
      const { body } = await server.get('/api/overview?period=15m');
      assert.equal(body.totals.count, 1);
      assert.equal(body.totals.blocked, 1);
      assert.equal(body.events[0].remote, '45.33.32.156');
      assert.equal(body.events[0].port, 22);
      assert.equal(body.received, 1);
    } finally {
      await server.stop();
    }
  });

  test('sena svar syns i listan men räknas inte som angrepp någonstans', async () => {
    const syslogPort = await freeUdpPort();
    const server = await realServer(folder(), { SYSLOG_PORT: String(syslogPort), AUTOBLOCK_MIN_HITS: '1' });
    const line = 'CEF:0|Ubiquiti|UniFi Network|11|203|Blocked by Firewall|4|dst=192.168.1.20 proto=TCP UNIFIdirection=incoming ';
    try {
      await sendUdp(syslogPort, line + 'src=142.251.150.7 spt=443 dpt=51234');
      await sendUdp(syslogPort, line + 'src=45.33.32.156 spt=443 dpt=22');
      await waitFor(async () => (await server.get('/health')).body, body => body.stored === 2);
      const { body } = await server.get('/api/overview?period=15m');
      assert.deepEqual([body.totals.count, body.totals.blocked], [2, 1]);
      assert.equal(body.events.find(event => event.remote === '142.251.150.7').action, 'reply');
      const blocked = (await server.get('/api/overview?period=15m&action=blocked')).body;
      assert.deepEqual(blocked.events.map(event => event.remote), ['45.33.32.156']);
      const toplists = (await server.get('/api/toplists?period=1h')).body;
      assert.deepEqual(toplists.attackers.map(row => row.address), ['45.33.32.156']);
      assert.equal(await (await fetch(server.base + '/api/blocklist.txt?period=1h')).text(), '45.33.32.156\n');
      assert.equal((await server.get('/api/trends?period=1h')).body.current.hits, 1);
      const reply = (await server.get('/api/host?ip=142.251.150.7')).body;
      assert.deepEqual([reply.count, reply.blocked, reply.signatures.length], [1, 0, 0]);
    } finally {
      await server.stop();
    }
  });

  test('paket från andra adresser än routern ignoreras', async () => {
    const syslogPort = await freeUdpPort();
    const server = await realServer(folder(), { SYSLOG_PORT: String(syslogPort), GATEWAY_IP: '127.0.0.2' });
    try {
      await sendUdp(syslogPort, 'CEF:0|Ubiquiti|UniFi Network|11|203|Blocked by Firewall|4|src=8.8.8.8 dst=192.168.1.1');
      await new Promise(resolve => setTimeout(resolve, 300));
      const { body } = await server.get('/health');
      assert.equal(body.received, 0);
      assert.equal(body.stored, 0);
      assert.equal(body.latestStored, null);
    } finally {
      await server.stop();
    }
  });

  test('IPFIX-flöden sparas som Trafikflöde (unknown)', async () => {
    const ipfixPort = await freeUdpPort();
    const server = await realServer(folder(), { IPFIX_PORT: String(ipfixPort) });
    try {
      const template = ipfixSet(2, ipfixWords(256, 5, 8, 4, 12, 4, 4, 1, 11, 2, 2, 4));
      const data = ipfixSet(256, Buffer.from([192, 168, 1, 20, 8, 8, 8, 8, 6, 1, 187, 0, 0, 0, 3]));
      await sendUdp(ipfixPort, ipfixMessage(template, data));
      const health = await waitFor(async () => (await server.get('/health')).body, body => body.flowEvents > 0);
      assert.equal(health.flowPackets, 1);
      assert.equal(health.flowEvents, 1);
      const { body } = await server.get('/api/overview?period=15m&action=unknown');
      assert.equal(body.totals.flows, 1);
      assert.equal(body.events[0].action, 'unknown');
      assert.equal(body.events[0].kind, 'flow');
      assert.equal(body.events[0].remote, '8.8.8.8');
      assert.equal(body.events[0].local, '192.168.1.20');
    } finally {
      await server.stop();
    }
  });

  test('/debug/unifi och /health säger att UniFi-API:t är avstängt utan nyckel', async () => {
    const server = await realServer(folder());
    try {
      assert.deepEqual((await server.get('/health')).body.unifiApi, { enabled: false });
      assert.deepEqual((await server.get('/debug/unifi')).body,
        { enabled: false, sample: null, skippedSample: null, clientSample: null });
    } finally {
      await server.stop();
    }
  });
});

describe('automatisk städning', () => {
  test('rensar gamla enhetsnamn och UniFi-rader och krymper databasen vid start', async () => {
    const dir = folder();
    const path = join(dir, 'atlas.sqlite');
    // Start once so every table exists, then fill it with old data.
    await (await realServer(dir)).stop();
    const database = new DatabaseSync(path);
    const now = Date.now();
    const filler = 'x'.repeat(500);
    const add = database.prepare("INSERT INTO events (ts, source, kind, label, action, direction, peer) VALUES (?, ?, 'firewall', ?, 'blocked', 'inbound', ?)");
    database.exec('BEGIN');
    for (let i = 0; i < 6000; i++) add.run(now - 40 * day, '203.0.113.1', filler, '203.0.113.1');
    add.run(now - 60_000, '203.0.113.2', 'kvar', '203.0.113.2');
    database.exec('COMMIT');
    const name = database.prepare('INSERT INTO device_names (ip, name, seen) VALUES (?, ?, ?)');
    name.run('192.168.1.10', 'Borta sedan länge', now - 200 * day);
    name.run('192.168.1.11', 'Sedd nyss', now - day);
    database.prepare('INSERT INTO device_names_unifi (ip, name, seen) VALUES (?, ?, ?)').run('192.168.1.12', 'Gammal', now - 200 * day);
    const flow = database.prepare('INSERT INTO unifi_flows (id, hits, ts) VALUES (?, 1, ?)');
    flow.run('gammal', now - 40 * day);
    flow.run('ny', now - 60_000);
    database.close();
    const bytesBefore = (await import('node:fs')).statSync(path).size;

    const server = await realServer(dir);
    const { body } = await server.get('/health');
    await server.stop();
    const { maintenance } = body;
    assert.ok(maintenance.lastRun > 0 && maintenance.lastTidy > 0);
    assert.equal(maintenance.lastError, null);
    assert.equal(maintenance.removed, 6000);
    assert.equal(maintenance.unifiFlows, 1);
    assert.equal(maintenance.names, 2);
    assert.equal(maintenance.vacuumed, true);
    assert.ok(maintenance.freedBytes > 2_000_000);
    assert.ok(maintenance.databaseBytes < bytesBefore / 4);

    const after = new DatabaseSync(path);
    assert.deepEqual(after.prepare('SELECT source FROM events').all().map(row => row.source), ['203.0.113.2']);
    assert.deepEqual(after.prepare('SELECT ip FROM device_names').all().map(row => row.ip), ['192.168.1.11']);
    assert.equal(after.prepare('SELECT COUNT(*) AS n FROM device_names_unifi').get().n, 0);
    assert.deepEqual(after.prepare('SELECT id FROM unifi_flows').all().map(row => row.id), ['ny']);
    after.close();
  });

  test('demoläget visar underhållet utan filstorlek', async () => {
    const server = await start({ DEMO_MODE: '1' });
    const { maintenance } = (await server.get('/health')).body;
    await server.stop();
    assert.ok(maintenance.lastRun > 0);
    assert.equal(maintenance.lastTidy, null);
    assert.equal(maintenance.databaseBytes, null);
    assert.equal(maintenance.lastError, null);
  });
});

describe('CrowdSec', () => {
  test('demoläget visar exempelspärrar och märker angripare', async () => {
    const server = await start({ DEMO_MODE: '1' });
    try {
      const { status, body } = await server.get('/api/crowdsec');
      assert.equal(status, 200);
      assert.equal(body.enabled, true);
      assert.equal(body.demo, true);
      assert.equal(body.groups.local + body.groups.manual, body.own.length);
      assert.ok(body.community.total >= 3);
      assert.ok(body.matchCount >= 2, 'demospärrar har synts i demotrafiken');
      const toplists = (await server.get('/api/toplists?period=24h')).body;
      assert.ok(toplists.attackers.some(row => row.crowdsec?.group === 'local'));
      const host = (await server.get('/api/host?ip=203.0.113.22')).body;
      assert.equal(host.crowdsec.group, 'local');
      const script = await fetch(server.base + '/crowdsec.js');
      assert.equal(script.status, 200);
    } finally {
      await server.stop();
    }
  });

  test('hämtar spärrar från LAPI och startar även med fel inställning', async () => {
    const keys = [];
    const lapi = createHttpServer((request, response) => {
      keys.push(request.headers['x-api-key']);
      response.setHeader('Content-Type', 'application/json');
      response.end(JSON.stringify({ new: [
        { id: 1, origin: 'crowdsec', scope: 'Ip', value: '45.33.32.156', duration: '3h59m', scenario: 'crowdsecurity/ssh-bf', type: 'ban' },
        { id: 2, origin: 'CAPI', scope: 'Ip', value: '198.51.100.7', duration: '160h', scenario: 'crowdsecurity/http-probing', type: 'ban' },
      ], deleted: [] }));
    });
    await new Promise(resolve => lapi.listen(0, '127.0.0.1', resolve));
    const server = await realServer(folder(), {
      CROWDSEC_URL: 'http://127.0.0.1:' + lapi.address().port, CROWDSEC_API_KEY: 'bouncer-nyckel',
    });
    try {
      let health;
      for (let i = 0; i < 50; i++) {
        health = (await server.get('/health')).body;
        if (health.crowdsec.lastOk) break;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.equal(health.crowdsec.enabled, true);
      assert.equal(health.crowdsec.total, 2);
      assert.equal(keys[0], 'bouncer-nyckel');
      assert.equal(JSON.stringify(health).includes('bouncer-nyckel'), false);
      const { body } = await server.get('/api/crowdsec');
      assert.equal(body.own.length, 1);
      assert.equal(body.own[0].ip, '45.33.32.156');
      assert.equal(body.own[0].scenario, 'crowdsecurity/ssh-bf');
      assert.equal(body.community.total, 1);
      assert.equal(JSON.stringify(body).includes('bouncer-nyckel'), false);
    } finally {
      await server.stop();
      lapi.close();
    }

    const bad = await realServer(folder(), { CROWDSEC_API_KEY: 'nyckel-utan-adress' });
    try {
      const { body } = await bad.get('/health');
      assert.equal(body.ok, true);
      assert.equal(body.crowdsec.enabled, false);
      assert.match(body.crowdsec.lastError, /CROWDSEC_URL/);
      const panel = (await bad.get('/api/crowdsec')).body;
      assert.equal(panel.enabled, false);
      assert.match(panel.error, /CROWDSEC_URL/);
    } finally {
      await bad.stop();
    }

    const offline = await realServer(folder(), { CROWDSEC_URL: 'http://127.0.0.1:9', CROWDSEC_API_KEY: 'k' });
    try {
      let body;
      for (let i = 0; i < 50 && !body?.crowdsec?.lastError; i++) {
        await new Promise(resolve => setTimeout(resolve, 50));
        ({ body } = await offline.get('/health'));
      }
      assert.equal(body.crowdsec.enabled, true);
      assert.match(body.crowdsec.lastError, /Kunde inte nå CrowdSec/);
    } finally {
      await offline.stop();
    }
  });
});

test('spärrpanelen: läses med GET, ändras bara med JSON från samma sida', async () => {
  const demo = await start({ DEMO_MODE: '1' });
  try {
    const { status, body } = await demo.get('/api/autoblock');
    assert.equal(status, 200);
    assert.deepEqual(body.active, { attackers: false, countries: false });
    assert.ok(body.attackers.length > 0);
    const post = (headers, text) => fetch(demo.base + '/api/autoblock', { method: 'POST', headers, body: text });
    assert.equal((await post({ 'Content-Type': 'text/plain' }, '{"attackers":true}')).status, 403);
    assert.equal((await post({ 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'cross-site' }, '{}')).status, 403);
    assert.equal((await post({ 'Content-Type': 'application/json' }, '{"attackers":true}')).status, 409);
    assert.equal((await fetch(demo.base + '/api/overview', { method: 'POST' })).status, 405);
    assert.equal((await fetch(demo.base + '/autoblock.js')).status, 200);
  } finally {
    await demo.stop();
  }
  const server = await start({ GATEWAY_IP: '127.0.0.1', DATA_DIR: folder() });
  try {
    const post = text => fetch(server.base + '/api/autoblock', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: text });
    const refused = await post('{"attackers":true}');
    assert.equal(refused.status, 400);
    assert.match((await refused.json()).error, /UNIFI_API_KEY/);
    assert.equal((await post('inte json')).status, 400);
    assert.deepEqual((await (await post('{"allow":["no"]}')).json()).settings.allow, ['SE', 'NO']);
    assert.equal((await server.get('/health')).body.autoblock.attackers, false);
  } finally {
    await server.stop();
  }
});

test('panelen svarar bara på IP-adresser, localhost och namn i ALLOWED_HOSTS', async () => {
  const server = await start({ DEMO_MODE: '1', ALLOWED_HOSTS: 'Tower.local, https://atlas.example.se/' });
  const status = (host, options = {}) => new Promise((resolve, reject) => {
    const request = httpRequest(server.base + (options.path ?? '/health'), { method: options.method, headers: { ...options.headers, Host: host } },
      response => { response.resume(); resolve(response.statusCode); });
    request.on('error', reject);
    request.end(options.body);
  });
  try {
    for (const host of ['192.168.1.50:8091', '192.168.1.50', '[::1]:8080', '[fd00::5]', 'localhost:8080', 'tower.local:8091', 'TOWER.LOCAL', 'atlas.example.se']) {
      assert.equal(await status(host), 200, host);
    }
    for (const host of ['evil.example', 'evil.example:8091', '192.168.1.50.evil.example', 'atlas.example.se.evil.example', 'localhost.evil.example']) {
      assert.equal(await status(host), 403, host);
    }
    assert.equal(await status('evil.example', { path: '/' }), 403);
    assert.equal(await status('evil.example:8091', { path: '/api/autoblock', method: 'POST', body: '{"attackers":true}',
      headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-origin' } }), 403);
  } finally {
    await server.stop();
  }
});

test('med ATLAS_PASSWORD krävs inloggning för allt utom själva sidan och ett kort /health', async () => {
  const key = 'nyckel-for-blocklistan';
  const server = await start({ DEMO_MODE: '1', ATLAS_PASSWORD: 'hemligt ord', ATLAS_API_KEY: key });
  const get = (path, headers = {}) => fetch(server.base + path, { headers });
  const post = (path, body, headers = {}) => fetch(server.base + path,
    { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const secret = ['/api/overview', '/api/toplists', '/api/blocklist.txt', '/api/trends', '/api/host?ip=203.0.113.22', '/api/autoblock',
    '/api/crowdsec', '/api/devices', '/debug/syslog', '/debug/unifi'];
  try {
    for (const path of secret) assert.equal((await get(path)).status, 401, path);
    assert.deepEqual(await (await get('/health')).json(), { ok: true });
    const start = await get('/');
    assert.equal(start.headers.get('cache-control'), 'no-store');
    assert.match(await start.text(), /id="login"/);
    assert.equal((await post('/api/autoblock', { attackers: true })).status, 401);

    assert.equal((await get('/api/blocklist.txt?key=' + key)).status, 200);
    assert.equal((await get('/api/blocklist.txt', { 'X-API-Key': key })).status, 200);
    for (const path of secret.filter(path => !path.includes('blocklist'))) {
      assert.equal((await get(path, { 'X-API-Key': key })).status, 401, 'nyckeln öppnar bara blocklistan: ' + path);
    }

    assert.equal((await post('/api/login', { password: 'fel' })).status, 401);
    assert.equal((await post('/api/login', null)).status, 401);
    assert.equal((await post('/api/login', { password: 'hemligt ord' }, { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
    const login = await post('/api/login', { password: 'hemligt ord' });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie').split(';')[0];
    for (const path of secret) assert.equal((await get(path, { cookie })).status, 200, path);
    assert.match(await (await get('/', { cookie })).text(), /id="map-view"/);
    assert.equal((await (await get('/api/overview', { cookie })).json()).login, true);
    const health = await (await get('/health', { cookie })).text();
    assert.deepEqual(JSON.parse(health).login, { enabled: true, apiKey: true, lastError: null });
    assert.equal(health.includes(key) || health.includes('hemligt'), false);
    assert.equal((await post('/api/autoblock', { attackers: true }, { cookie })).status, 409);

    assert.equal((await post('/api/logout', {}, { cookie })).status, 200);
    assert.equal((await get('/api/overview', { cookie })).status, 401);
  } finally {
    await server.stop();
  }
});
