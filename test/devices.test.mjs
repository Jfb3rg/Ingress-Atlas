import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { openDevices, parseDeviceNames } from '../devices.mjs';
import { openStore } from '../store.mjs';
import { ipList, parseUniFi } from '../unifi.mjs';

const options = { excluded: ipList(''), destinations: ipList(''), wanInterfaces: new Set() };

test('reads device names from IP=name lists and JSON', () => {
  assert.deepEqual([...parseDeviceNames('192.168.1.20=Laptop; 192.168.1.31 = Johans mobil\n# kommentar\n192.168.1.40 TV')],
    [['192.168.1.20', 'Laptop'], ['192.168.1.31', 'Johans mobil'], ['192.168.1.40', 'TV']]);
  assert.deepEqual([...parseDeviceNames('{"192.168.1.9": "NAS"}')], [['192.168.1.9', 'NAS']]);
  assert.throws(() => parseDeviceNames('laptop=192.168.1.2'), /IP=namn/);
});

test('takes the client name from UniFi CEF fields and prose', () => {
  const head = 'CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|';
  const alias = parseUniFi(head + 'dst=8.8.8.8 UNIFIsrcClientAlias=Laptop UNIFIsrcClientIp=192.168.1.23 ' +
    'msg=Laptop was blocked from accessing 8.8.8.8 by the Block DNS Firewall Policy.', options);
  assert.equal(alias.device, 'Laptop');
  const prose = parseUniFi(head + 'UNIFIsrcClientIp=192.168.1.24 dst=1.1.1.1 ' +
    'msg=Köks-iPad was blocked from accessing 1.1.1.1 by the Block Firewall Policy.', options);
  assert.equal(prose.device, 'Köks-iPad');
  const inbound = parseUniFi('CEF:0|Ubiquiti|UniFi Network|11.0.104|200|Threat Detected|7|' +
    'UNIFIdirection=incoming src=85.217.140.40 dst=192.168.50.9 UNIFIdstClientAlias=Server dpt=80', options);
  assert.equal(inbound.device, 'Server');
  const unnamed = parseUniFi(head + 'msg=8.8.8.8 was blocked from accessing 192.168.1.1 by Default Policy.', options);
  assert.equal(unnamed.device, undefined);
});

test('groups traffic per local device and country with names from config, file and logs', () => {
  const folder = mkdtempSync(join(tmpdir(), 'atlas-devices-'));
  try {
    const file = join(folder, 'devices.txt');
    writeFileSync(file, '192.168.1.31=Mobil\n');
    const store = openStore(':memory:');
    const devices = openDevices(store.database, { names: '192.168.1.20=Laptop', file });
    devices.remember('192.168.1.20', 'Loggnamn');
    devices.remember('192.168.1.42', 'TV');
    const now = Date.now();
    const row = (source, destination, direction, action, country) => store.save(
      { source, destination, peer: direction === 'outbound' ? destination : source, direction, action, kind: 'firewall' },
      now, { country });
    row('192.168.1.20', '8.8.8.8', 'outbound', 'allowed', 'US');
    row('192.168.1.20', '8.8.4.4', 'outbound', 'blocked', 'US');
    row('192.168.1.20', '9.9.9.9', 'outbound', 'allowed', 'CH');
    row('85.1.1.1', '192.168.1.42', 'inbound', 'blocked', 'FR');
    row('192.168.1.31', '1.1.1.1', 'outbound', 'unknown', 'SE');
    row('192.168.1.77', '1.0.0.1', 'outbound', 'allowed', null);
    store.flush();

    const all = devices.summary(now - 60_000);
    assert.deepEqual(all.map(device => [device.ip, device.name, device.count, device.blocked, device.countries]), [
      ['192.168.1.20', 'Laptop', 3, 1, 2],
      ['192.168.1.31', 'Mobil', 1, 0, 1],
      ['192.168.1.42', 'TV', 1, 1, 1],
      ['192.168.1.77', null, 1, 0, 0],
    ]);
    assert.deepEqual(all[0].countryList, [{ country: 'US', count: 2, blocked: 1 }, { country: 'CH', count: 1, blocked: 0 }]);
    assert.deepEqual(all[3].countryList, []);
    assert.deepEqual(devices.summary(now - 60_000, 'blocked').map(device => device.ip), ['192.168.1.20', '192.168.1.42']);

    const reopened = openDevices(store.database);
    assert.equal(reopened.nameOf('192.168.1.42'), 'TV');
    store.close();
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});

test('names from UniFi rank below the config and file but above names from logs', () => {
  const store = openStore(':memory:');
  const devices = openDevices(store.database, { names: '192.168.1.20=Laptop' });
  devices.remember('192.168.1.20', 'UniFi-laptop', Date.now(), { source: 'unifi' });
  devices.remember('192.168.1.30', 'Loggnamn');
  devices.remember('192.168.1.30', 'Köks-iPad', Date.now(), { source: 'unifi' });
  devices.remember('192.168.1.40', 'Bara logg');
  assert.equal(devices.nameOf('192.168.1.20'), 'Laptop');
  assert.equal(devices.nameOf('192.168.1.30'), 'Köks-iPad');
  assert.equal(devices.nameOf('192.168.1.40'), 'Bara logg');
  assert.equal(openDevices(store.database).nameOf('192.168.1.30'), 'Köks-iPad');
  store.close();
});

test('prune forgets learned names that have not been seen for a long time, but never configured names', () => {
  const store = openStore(':memory:');
  const day = 86_400_000;
  const now = Date.now();
  const devices = openDevices(store.database, { names: '192.168.1.20=Laptop' });
  devices.remember('192.168.1.20', 'Gammal logg', now - 200 * day);
  devices.remember('192.168.1.30', 'Gammal UniFi', now - 200 * day, { source: 'unifi' });
  devices.remember('192.168.1.31', 'Gammal logg 2', now - 100 * day);
  devices.remember('192.168.1.40', 'Ny', now - day);
  devices.remember('192.168.1.41', 'Ny UniFi', now - day, { source: 'unifi' });

  assert.equal(devices.prune(now - 90 * day), 3);
  assert.equal(devices.nameOf('192.168.1.20'), 'Laptop');
  assert.equal(devices.nameOf('192.168.1.30'), null);
  assert.equal(devices.nameOf('192.168.1.31'), null);
  assert.equal(devices.nameOf('192.168.1.40'), 'Ny');
  assert.equal(devices.nameOf('192.168.1.41'), 'Ny UniFi');
  const reopened = openDevices(store.database);
  assert.equal(reopened.nameOf('192.168.1.30'), null, 'also gone from disk');
  assert.equal(reopened.nameOf('192.168.1.40'), 'Ny');
  assert.equal(devices.prune(now - 90 * day), 0);

  // A forgotten device that shows up again gets its name back.
  devices.remember('192.168.1.31', 'Tillbaka', now);
  assert.equal(devices.nameOf('192.168.1.31'), 'Tillbaka');
  store.close();
});

test('never uses a MAC address as a device name and drops stored ones', () => {
  const folder = mkdtempSync(join(tmpdir(), 'atlas-mac-'));
  try {
    const path = join(folder, 'atlas.sqlite');
    let store = openStore(path);
    let devices = openDevices(store.database);
    devices.remember('192.168.1.5', 'Laptop', Date.now(), { source: 'unifi' });
    devices.remember('192.168.1.6', 'aa:bb:cc:dd:ee:ff', Date.now(), { source: 'unifi' });
    devices.remember('192.168.1.7', 'AABB.CCDD.EEFF');
    assert.equal(devices.nameOf('192.168.1.6'), null);
    assert.equal(devices.nameOf('192.168.1.7'), null);
    // A MAC name written by an older version is removed at start, so the real name can take its place.
    store.database.prepare('INSERT INTO device_names_unifi (ip, name, seen) VALUES (?, ?, ?)').run('192.168.1.8', 'AA-BB-CC-DD-EE-01', Date.now());
    store.database.prepare('INSERT INTO device_names (ip, name, seen) VALUES (?, ?, ?)').run('192.168.1.9', 'aabbccddee02', Date.now());
    store.close();
    store = openStore(path);
    devices = openDevices(store.database);
    assert.equal(devices.nameOf('192.168.1.5'), 'Laptop');
    assert.equal(devices.nameOf('192.168.1.8'), null);
    assert.equal(devices.nameOf('192.168.1.9'), null);
    assert.equal(store.database.prepare('SELECT COUNT(*) AS n FROM device_names_unifi').get().n, 1);
    assert.equal(store.database.prepare('SELECT COUNT(*) AS n FROM device_names').get().n, 0);
    store.close();
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});

test('sums upload and download per device and can rank devices by data volume', () => {
  const store = openStore(':memory:');
  const devices = openDevices(store.database);
  const now = Date.now();
  const flow = (source, destination, direction, upload, download) => store.save({
    source, destination, peer: direction === 'outbound' ? destination : source, direction, action: 'unknown', kind: 'flow',
    upload, download,
  }, now);
  for (let i = 0; i < 5; i++) flow('192.168.1.20', '8.8.8.8', 'outbound', 100, 1000);
  flow('192.168.1.57', '9.9.9.9', 'outbound', 4_000_000_000, 2000);
  flow('8.8.4.4', '192.168.1.57', 'inbound', 10, 500);
  store.flush();
  const byEvents = devices.summary(now - 60_000);
  assert.deepEqual(byEvents.map(device => [device.ip, device.upload, device.download]), [
    ['192.168.1.20', 500, 5000],
    ['192.168.1.57', 4_000_000_010, 2500],
  ]);
  assert.deepEqual(devices.summary(now - 60_000, 'all', 'data').map(device => device.ip), ['192.168.1.57', '192.168.1.20']);
  store.close();
});
