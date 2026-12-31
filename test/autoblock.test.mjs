import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { autoblockConfig, countryCodes, createAutoblock, listName, marker, safeAutoblockConfig, safePolicy } from '../autoblock.mjs';

const ext = 'zone-ext';
const now = 1_790_000_000_000;

// A small copy of the parts of the UniFi integration API the module uses.
async function fakeUniFi({ mangle = policy => policy, policies = [], failOrdering = false } = {}) {
  const state = { lists: [], policies: [...policies], order: policies.map(policy => policy.id), calls: [], down: false, next: 1 };
  const zones = [
    { id: ext, name: 'External', networkIds: [] }, { id: 'zone-int', name: 'Internal', networkIds: ['lan'] },
    { id: 'zone-gw', name: 'Gateway', networkIds: [] }, { id: 'zone-vpn', name: 'Vpn', networkIds: [] },
  ];
  const server = createServer((request, response) => {
    let text = '';
    request.on('data', chunk => { text += chunk; });
    request.on('end', () => {
      const url = new URL('http://x' + request.url);
      const path = url.pathname.replace('/proxy/network/integration/v1', '');
      const body = text ? JSON.parse(text) : null;
      state.calls.push({ method: request.method, path, body });
      const send = (value, code = 200) => { response.statusCode = code; response.end(value === undefined ? '' : JSON.stringify(value)); };
      if (state.down) return send({ message: 'nere' }, 500);
      const page = rows => send({ offset: 0, limit: 200, count: rows.length, totalCount: rows.length, data: rows });
      if (path === '/sites') return page([{ id: 'site-1', internalReference: 'default', name: 'Default' }]);
      const rest = path.replace('/sites/site-1', '');
      if (rest === '/firewall/zones') return page(zones);
      if (rest === '/firewall/policies/ordering') {
        if (failOrdering) return send({ message: 'går inte' }, 400);
        if (request.method === 'PUT') state.order = body.orderedFirewallPolicyIds.beforeSystemDefined;
        return send({ orderedFirewallPolicyIds: { beforeSystemDefined: state.order, afterSystemDefined: [] } });
      }
      const [, key, id] = /^\/(?:firewall\/)?(policies|traffic-matching-lists)(?:\/(.+))?$/.exec(rest) ?? [];
      const name = key === 'policies' ? 'policies' : 'lists';
      if (request.method === 'GET') return page(state[name]);
      if (name === 'lists' && body && !body.items.length) return send({ message: 'items must not be empty' }, 400);
      if (request.method === 'DELETE') {
        state[name] = state[name].filter(row => row.id !== id);
        return send(undefined);
      }
      const saved = { ...(name === 'policies' ? mangle(structuredClone(body)) : body), id: id ?? name + '-' + state.next++ };
      if (id) state[name] = state[name].map(row => row.id === id ? saved : row);
      else {
        state[name].push(saved);
        if (name === 'policies') state.order.push(saved.id);
      }
      send(saved, id ? 200 : 201);
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { state, close: () => server.close(), connection: { url: 'http://127.0.0.1:' + server.address().port, apiKey: 'k', site: 'default' } };
}

function history(rows) {
  const database = new DatabaseSync(':memory:');
  database.exec('CREATE TABLE events (id INTEGER PRIMARY KEY, ts INTEGER, source TEXT, peer TEXT, kind TEXT, action TEXT, direction TEXT, country TEXT, hits INTEGER)');
  const insert = database.prepare('INSERT INTO events (ts, source, peer, kind, action, direction, country, hits) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  for (const row of rows) {
    insert.run(now - (row.ago ?? 1000), row.ip, row.ip, row.kind ?? 'firewall', row.action ?? 'blocked', row.direction ?? 'inbound', row.country ?? null, row.hits ?? 50);
  }
  return database;
}
const attackers = [
  { ip: '45.33.1.1', country: 'CN' }, { ip: '45.33.1.2', country: 'CN' }, { ip: '45.33.1.3', country: 'CN' },
  { ip: '80.10.1.1', country: 'NL' }, { ip: '80.10.1.2', country: 'NL' }, { ip: '80.10.1.3', country: 'NL' },
  { ip: '90.1.1.1', country: 'SE' }, { ip: '90.1.1.2', country: 'SE' }, { ip: '90.1.1.3', country: 'SE' },
  { ip: '46.1.1.1', country: 'BR' },
];
const make = (database, connection, env = {}, extra = {}) =>
  createAutoblock(database, { config: autoblockConfig(env), connection, now: () => now, ...extra });

test('inställningar: Sverige är alltid undantaget och fel stänger bara av', () => {
  assert.deepEqual(autoblockConfig({}).allow, ['SE', 'NL', 'DE', 'US']);
  assert.deepEqual(countryCodes('no, dk;fi'), ['SE', 'NO', 'DK', 'FI']);
  assert.throws(() => countryCodes('Norge'), /Ogiltig landskod/);
  const safe = safeAutoblockConfig({ AUTOBLOCK_DAYS: 'x' }, () => {});
  assert.equal(safe.config.locked, true);
  assert.match(safe.error, /AUTOBLOCK_DAYS/);
});

test('väljer bara utländska publika adresser med tillräckligt många inkommande angrepp', () => {
  const block = make(history([
    ...attackers,
    { ip: '192.168.1.5', country: 'CN' }, { ip: '45.33.9.1', country: 'CN', hits: 3 }, { ip: '45.33.9.2' },
    { ip: '45.33.9.3', country: 'CN', direction: 'outbound' }, { ip: '45.33.9.4', country: 'CN', action: 'unknown', kind: 'flow' },
    { ip: '45.33.9.7', country: 'CN', action: 'reply' },
    { ip: '45.33.9.5', country: 'CN', ago: 8 * 86_400_000 }, { ip: '45.33.9.6', country: 'CN' }, { ip: '2a00::1', country: 'CN' },
    { ip: '47.0.0.1', country: 'BR', kind: 'ips', action: 'allowed', hits: 10 },
  ]), null, {}, { skip: ip => ip === '45.33.9.6' });
  const picked = block.candidates();
  assert.deepEqual(picked.attackers.map(row => row.address), ['47.0.0.1', '45.33.1.1', '45.33.1.2', '45.33.1.3', '46.1.1.1', '80.10.1.1', '80.10.1.2', '80.10.1.3']);
  assert.deepEqual(picked.countries.map(row => row.country), ['CN']);
  assert.deepEqual(picked.spared.map(row => row.country), ['NL']);
});

test('säkerhetskontrollen stoppar regler som kan slå ut hemmanätet', () => {
  const good = {
    action: { type: 'BLOCK' }, connectionStateFilter: ['NEW'], destination: { zoneId: 'int' },
    source: { zoneId: ext, trafficFilter: { type: 'REGION', regionFilter: { regions: ['CN'] } } },
  };
  assert.equal(safePolicy(good, ext), true);
  assert.equal(safePolicy({ ...good, source: { zoneId: ext } }, ext), false, 'utan filter blockeras allt');
  assert.equal(safePolicy({ ...good, connectionStateFilter: undefined }, ext), false, 'svarstrafik måste släppas');
  assert.equal(safePolicy({ ...good, connectionStateFilter: ['NEW', 'ESTABLISHED'] }, ext), false);
  assert.equal(safePolicy({ ...good, source: { ...good.source, zoneId: 'int' } }, ext), false, 'bara utifrån');
  for (const regions of [[], ['CN', 'SE']]) {
    assert.equal(safePolicy({ ...good, source: { zoneId: ext, trafficFilter: { type: 'REGION', regionFilter: { regions } } } }, ext), false);
  }
  const list = matchOpposite => ({ ...good, source: { zoneId: ext, trafficFilter: { type: 'IP_ADDRESS',
    ipAddressFilter: { type: 'TRAFFIC_MATCHING_LIST', trafficMatchingListId: 'l', matchOpposite } } } });
  assert.equal(safePolicy(list(false), ext), true);
  assert.equal(safePolicy(list(true), ext), false, 'omvänd lista blockerar alla andra');
});

test('av från början, slås på, uppdateras och städar bara efter sig själv', async () => {
  const mine = { id: 'johan', name: 'Johans regel', description: 'min', enabled: true };
  const unifi = await fakeUniFi({ policies: [mine] });
  const { state } = unifi;
  try {
    const database = history(attackers);
    let block = make(database, unifi.connection);
    await block.sync();
    assert.equal(state.calls.length, 0, 'rör inte UniFi när allt är av');

    block.update({ attackers: true });
    await block.sync();
    assert.equal(block.status().lastError, null);
    assert.equal(state.lists[0].name, listName);
    assert.equal(state.lists[0].items.length, 7);
    assert.equal(state.lists[0].items.some(item => item.value.startsWith('90.')), false);
    const own = () => state.policies.filter(policy => policy.description === marker);
    assert.deepEqual(own().map(policy => policy.destination.zoneId), ['zone-int', 'zone-gw']);
    assert.ok(own().every(policy => policy.enabled && safePolicy(policy, ext)));
    assert.equal(state.order.at(-1), 'johan', 'egna regler läggs före');
    const created = state.calls.filter(call => call.method === 'POST' && call.path.endsWith('/policies'));
    assert.ok(created.every(call => call.body.enabled === false), 'skapas avstängd och slås på efter kontroll');

    state.calls.length = 0;
    await block.sync();
    assert.ok(state.calls.every(call => call.method === 'GET'), 'inga ändringar när inget är nytt');

    block.update({ countries: true });
    await block.sync();
    const regions = () => own().find(policy => policy.source.trafficFilter.type === 'REGION')?.source.trafficFilter.regionFilter.regions;
    assert.deepEqual(regions(), ['CN']);
    assert.equal(own().length, 4);
    block.update({ allow: ['CN'] });
    await block.sync();
    assert.deepEqual(regions(), ['NL']);

    // A paused policy stays paused, and settings survive a restart.
    own()[0].enabled = false;
    block = make(database, unifi.connection);
    await block.sync();
    assert.equal(own()[0].enabled, false);
    assert.equal(block.status().paused, 1);

    // Switching off while UniFi is down is retried, also after a restart.
    state.down = true;
    block.update({ attackers: false, countries: false });
    await block.sync();
    assert.match(block.status().lastError, /HTTP 500: nere/);
    assert.equal(block.status().applied, true);
    state.down = false;
    block = make(database, unifi.connection);
    await block.sync();
    assert.deepEqual(state.policies, [mine]);
    assert.equal(block.status().applied, false);
  } finally {
    unifi.close();
  }
});

test('tar bort regeln om UniFi tappar filtret', async () => {
  for (const mangle of [
    policy => { delete policy.source.trafficFilter; return policy; },
    policy => { delete policy.connectionStateFilter; return policy; },
    policy => { if (policy.enabled) delete policy.source.trafficFilter; return policy; },
  ]) {
    const unifi = await fakeUniFi({ mangle });
    try {
      const block = make(history(attackers), unifi.connection);
      block.update({ attackers: true, countries: true });
      await block.sync();
      assert.match(block.status().lastError, /oväntat sätt/);
      assert.equal(unifi.state.policies.length, 0);
    } finally {
      unifi.close();
    }
  }
});

test('tom lista får en ofarlig platshållare och ordningsfel blir en varning', async () => {
  const unifi = await fakeUniFi({ failOrdering: true });
  try {
    const block = make(history([]), unifi.connection);
    block.update({ attackers: true, countries: true });
    await block.sync();
    assert.equal(block.status().lastError, null);
    assert.match(block.status().warning, /går inte/);
    assert.deepEqual(unifi.state.lists[0].items, [{ type: 'IP_ADDRESS', value: '192.0.2.1' }]);
    assert.ok(unifi.state.policies.every(policy => policy.source.trafficFilter.type === 'IP_ADDRESS'));
  } finally {
    unifi.close();
  }
});

test('AUTOBLOCK=0 låser och städar, och utan API-nyckel går det inte att slå på', async () => {
  const unifi = await fakeUniFi();
  try {
    const database = history(attackers);
    const block = make(database, unifi.connection);
    block.update({ attackers: true });
    await block.sync();
    assert.equal(unifi.state.policies.length, 2);
    const locked = make(database, unifi.connection, { AUTOBLOCK: '0' });
    await locked.sync();
    assert.equal(unifi.state.policies.length, 0);
    assert.throws(() => locked.update({ countries: true }), /AUTOBLOCK=0/);
    assert.throws(() => make(history([]), null).update({ attackers: true }), /API-nyckel/);
    assert.throws(() => block.update({ attackers: 'ja' }), /Ogiltig/);
  } finally {
    unifi.close();
  }
});
