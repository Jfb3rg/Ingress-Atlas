import assert from 'node:assert/strict';
import test from 'node:test';
import { openStore } from '../store.mjs';
import { createHostDetails, isPrivate } from '../host.mjs';
import { localSide } from '../devices.mjs';

const day = 86_400_000;
const now = 40 * day + 12 * 3_600_000;
const inbound = (peer, device, kind, action, port, label = null) => ({
  source: peer, destination: device, peer, protocol: 'TCP', port, kind, label, action, direction: 'inbound',
});
const outbound = (device, peer, port, hits = 1) => ({
  source: device, destination: peer, peer, protocol: 'TCP', port, kind: 'flow', label: null,
  action: 'unknown', direction: 'outbound', hits,
});

function fixture() {
  const store = openStore(':memory:');
  const save = (row, ts, country, network = country + '-nät') => store.save(row, ts, { country, city: null, network });
  save(outbound('192.168.1.20', '198.51.100.1', 443, 5), now - 1000, 'US');
  save(outbound('192.168.1.20', '198.51.100.2', 53, 2), now - 2 * day, 'SE');
  save(inbound('203.0.113.9', '192.168.1.20', 'ips', 'blocked', 22, 'ET SCAN SSH'), now - 3000, 'CN');
  save(inbound('203.0.113.9', '192.168.1.20', 'ips', 'blocked', 22, 'ET SCAN SSH'), now - day, 'CN');
  save(inbound('203.0.113.9', '192.168.1.30', 'firewall', 'blocked', 3389, 'Block RDP'), now - 4000, 'CN');
  // Older than the retention window.
  save(inbound('203.0.113.9', '192.168.1.30', 'firewall', 'blocked', 3389, 'Gammal'), now - 31 * day, 'CN');
  store.flush();
  const names = new Map([['192.168.1.20', 'Laptop']]);
  const hosts = createHostDetails(store.database, {
    retentionDays: 30, nameOf: ip => names.get(ip) ?? null, networkName: ip => 'ASN för ' + ip,
    geolocate: ip => ({ country: 'NL', city: 'Amsterdam', network: 'Geo ' + ip }),
  });
  return { store, hosts };
}

test('ett externt IP visar enheter det nått, signaturer och tidslinje', () => {
  const { hosts } = fixture();
  const host = hosts.details('203.0.113.9', { now });
  assert.equal(host.role, 'remote');
  assert.equal(host.country, 'NL');
  assert.equal(host.network, 'Geo 203.0.113.9');
  assert.equal(host.count, 3);
  assert.equal(host.blocked, 3);
  assert.equal(host.ips, 2);
  assert.equal(host.first, now - day);
  assert.equal(host.last, now - 3000);
  assert.deepEqual(host.partners.map(row => [row.address, row.name, row.count]),
    [['192.168.1.20', 'Laptop', 2], ['192.168.1.30', null, 1]]);
  assert.deepEqual(host.signatures.map(row => [row.kind, row.label, row.count]),
    [['ips', 'ET SCAN SSH', 2], ['firewall', 'Block RDP', 1]]);
  assert.deepEqual(host.ports.map(row => row.port), [22, 3389]);
  assert.equal(host.timeline.length, 30);
  assert.deepEqual(host.timeline.slice(-2).map(row => row.count), [1, 2]);
  assert.deepEqual(host.timeline.slice(-2).map(row => row.hostile), [1, 2]);
  assert.equal(host.timeline.reduce((sum, row) => sum + row.count, 0), 3);
});

test('en enhet hemma visar länder, tjänster och vad som blockerats mot den', () => {
  const { hosts } = fixture();
  const host = hosts.details('192.168.1.20', { now });
  assert.equal(host.role, 'local');
  assert.equal(host.name, 'Laptop');
  assert.equal(host.network, null);
  assert.equal(host.count, 9);
  assert.equal(host.flows, 7);
  assert.equal(host.outbound, 7);
  assert.equal(host.inbound, 2);
  assert.deepEqual(host.countries.map(row => [row.country, row.count]), [['US', 5], ['CN', 2], ['SE', 2]]);
  assert.deepEqual(host.ports.map(row => [row.port, row.count]), [[443, 5], [22, 2], [53, 2]]);
  assert.deepEqual(host.partners.map(row => row.address), ['198.51.100.1', '198.51.100.2', '203.0.113.9']);
  assert.equal(host.partners[0].network, 'US-nät');
  assert.deepEqual(host.attackers.map(row => [row.address, row.ips]), [['203.0.113.9', 2]]);
  assert.deepEqual(host.signatures.map(row => row.label), ['ET SCAN SSH']);
});

test('tidslinjen följer tittarens tidszon', () => {
  const { hosts } = fixture();
  // now - 1000 is just before noon UTC; 13 hours ahead it already belongs to the next day.
  const utc = hosts.details('192.168.1.20', { now, offset: 0 }).timeline;
  const ahead = hosts.details('192.168.1.20', { now, offset: 13 * 60 }).timeline;
  assert.equal(utc.at(-1).count, 6);
  assert.equal(ahead.at(-1).count, 6);
  assert.equal(ahead.at(-1).day, utc.at(-1).day + day - 13 * 3_600_000);
});

test('okänd adress ger tomma listor och roll efter adresstyp', () => {
  const { hosts } = fixture();
  const local = hosts.details('192.168.1.99', { now });
  assert.equal(local.role, 'local');
  assert.equal(local.count, 0);
  assert.equal(local.first, null);
  const remote = hosts.details('192.0.2.1', { now });
  assert.equal(remote.role, 'remote');
  assert.equal(remote.country, 'NL');
  assert.equal(remote.timeline.length, 30);
});

test('isPrivate känner igen hemmaadresser', () => {
  for (const ip of ['10.0.0.1', '172.16.5.5', '192.168.1.1', '169.254.1.1', 'fd00::1', 'fe80::1']) assert.ok(isPrivate(ip), ip);
  for (const ip of ['8.8.8.8', '172.32.0.1', '2001:db8::1']) assert.ok(!isPrivate(ip), ip);
});

test('uppslagningar använder index i stället för att läsa hela tabellen', () => {
  const { store } = fixture();
  const plan = sql => store.database.prepare('EXPLAIN QUERY PLAN ' + sql).all('x', 0).map(row => row.detail).join(' ');
  assert.match(plan('SELECT SUM(hits) FROM events WHERE COALESCE(peer, source) = ? AND ts >= ?'), /events_remote/);
  assert.match(plan('SELECT SUM(hits) FROM events WHERE ' + localSide + ' = ? AND ts >= ?'), /events_local/);
});
