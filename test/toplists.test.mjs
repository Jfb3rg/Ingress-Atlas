import assert from 'node:assert/strict';
import test from 'node:test';
import { openStore } from '../store.mjs';
import { createToplists } from '../toplists.mjs';

const event = (peer, kind, action, port, label = null) => ({
  source: peer, destination: '192.168.1.10', peer, protocol: 'TCP', port, kind, label, action, direction: 'inbound',
});

test('ranks hostile addresses, countries and ports and leaves allowed traffic out', () => {
  const store = openStore(':memory:');
  const now = 10_000_000;
  const save = (row, ts, country) => store.save(row, ts, { country, network: country + '-nät' });
  // A scanner hitting many ports, blocked only.
  for (const port of [22, 23, 80, 443, 3389]) save(event('203.0.113.5', 'firewall', 'blocked', port), now - 1000, 'CN');
  // Fewer hits but IPS alerts rank first.
  save(event('198.51.100.7', 'ips', 'allowed', 445, 'ET SCAN old'), now - 3000, 'RU');
  save(event('198.51.100.7', 'ips', 'allowed', 445, 'ET SCAN new'), now - 2000, 'RU');
  // Allowed firewall traffic and flows are not hostile.
  save(event('192.0.2.9', 'firewall', 'allowed', 443), now - 1000, 'SE');
  save(event('192.0.2.8', 'flow', 'unknown', 443), now - 1000, 'SE');
  // Too old for the window.
  save(event('192.0.2.77', 'firewall', 'blocked', 22), now - 60_000, 'US');
  store.flush();

  const lists = createToplists(store.database);
  const { attackers, countries, ports } = lists.toplists(now - 10_000);
  assert.deepEqual(attackers.map(row => row.address), ['198.51.100.7', '203.0.113.5']);
  assert.equal(attackers[0].ips, 2);
  assert.equal(attackers[0].signature, 'ET SCAN new');
  assert.equal(attackers[0].network, 'RU-nät');
  assert.equal(attackers[1].signature, null, 'no IPS signature borrowed from another address');
  assert.equal(attackers[1].count, 5);
  assert.equal(attackers[1].blocked, 5);
  assert.equal(attackers[1].ports, 5);
  assert.equal(attackers[1].last, now - 1000);
  assert.deepEqual(countries.map(row => [row.label, row.count, row.addresses]), [['CN', 5, 1], ['RU', 2, 1]]);
  assert.deepEqual({ ...ports[0] }, { label: 445, count: 2, addresses: 1, ips: 2 });
  assert.equal(ports.length, 6);

  assert.deepEqual(lists.blocklist(now - 10_000), ['198.51.100.7', '203.0.113.5']);
  assert.deepEqual(lists.blocklist(now - 100_000), ['198.51.100.7', '203.0.113.5', '192.0.2.77']);
  assert.equal(lists.toplists(now - 10_000, 1).attackers.length, 1);
  store.close();
});
