import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { createCrowdsec, createCrowdsecView, crowdsecConfig, originGroup, parseDuration, safeCrowdsecConfig } from '../crowdsec.mjs';

const reply = body => ({ ok: true, status: 200, json: async () => body });

test('läser Go-tider från LAPI', () => {
  assert.equal(parseDuration('3h59m58.5s'), 3 * 3_600_000 + 59 * 60_000 + 58_500);
  assert.equal(parseDuration('150ms'), 150);
  assert.equal(parseDuration('-2s'), -2000);
  assert.equal(parseDuration('igår'), null);
  assert.equal(parseDuration(''), null);
});

test('grupperar ursprung som cscli', () => {
  assert.equal(originGroup('crowdsec'), 'local');
  assert.equal(originGroup('cscli'), 'manual');
  assert.equal(originGroup('CAPI'), 'community');
  assert.equal(originGroup('lists'), 'lists');
});

test('inställningar: av utan värden, tvättar och kräver båda', () => {
  assert.equal(crowdsecConfig({}), null);
  const config = crowdsecConfig({ CROWDSEC_URL: ' 192.168.1.10:8081/v1/ ', CROWDSEC_API_KEY: '\u200babc123 ' });
  assert.deepEqual(config, { url: 'http://192.168.1.10:8081', apiKey: 'abc123', pollSeconds: 60 });
  assert.throws(() => crowdsecConfig({ CROWDSEC_URL: 'http://x:8081' }), /CROWDSEC_API_KEY/);
  assert.throws(() => crowdsecConfig({ CROWDSEC_API_KEY: 'k' }), /CROWDSEC_URL/);
  assert.throws(() => crowdsecConfig({ CROWDSEC_API_KEY: 'k', CROWDSEC_URL: 'ftp://x' }), /http/);
  assert.throws(() => crowdsecConfig({ CROWDSEC_API_KEY: 'k', CROWDSEC_URL: 'http://x', CROWDSEC_POLL_SECONDS: '5' }), /10–3600/);
  const logged = [];
  const safe = safeCrowdsecConfig({ CROWDSEC_API_KEY: 'k' }, line => logged.push(line));
  assert.equal(safe.config, null);
  assert.match(safe.error, /CROWDSEC_URL/);
  assert.equal(logged.length, 1);
});

test('hämtar hela listan, sedan ändringar, och synkar om efter fel', async () => {
  let time = 1_000_000;
  const calls = [];
  const answers = [
    reply({ new: [
      { id: 1, origin: 'crowdsec', scope: 'Ip', value: '203.0.113.5', duration: '4h', scenario: 'crowdsecurity/http-probing', type: 'ban' },
      { id: 2, origin: 'CAPI', scope: 'Ip', value: '198.51.100.7', duration: '100h', scenario: 'crowdsecurity/ssh-bf', type: 'ban' },
      { id: 3, origin: 'lists', scope: 'Range', value: '192.0.2.0/24', duration: '10h', scenario: 'lists:firehol', type: 'ban' },
    ], deleted: null }),
    reply({ new: [{ id: 4, origin: 'cscli', scope: 'Ip', value: '203.0.113.9', duration: '1h', scenario: 'manual', type: 'ban' }],
      deleted: [{ id: 2, origin: 'CAPI', scope: 'Ip', value: '198.51.100.7', duration: '-1s', scenario: 'crowdsecurity/ssh-bf' }] }),
    { ok: false, status: 403 },
    reply({ new: [{ id: 1, origin: 'crowdsec', scope: 'Ip', value: '203.0.113.5', duration: '3h', scenario: 'crowdsecurity/http-probing' }] }),
  ];
  const crowdsec = createCrowdsec({ url: 'http://lapi:8081', apiKey: 'hemlig', pollSeconds: 60 }, {
    now: () => time,
    geolocate: ip => ({ country: ip.startsWith('203.') ? 'US' : 'DE' }),
    send: async (url, options) => {
      calls.push({ url, key: options.headers['X-Api-Key'] });
      return answers.shift();
    },
  });
  await crowdsec.poll();
  assert.equal(calls[0].url, 'http://lapi:8081/v1/decisions/stream?startup=true');
  assert.equal(calls[0].key, 'hemlig');
  assert.equal(crowdsec.status.total, 3);
  assert.equal(crowdsec.lookup('203.0.113.5').group, 'local');
  assert.equal(crowdsec.lookup('203.0.113.5').country, 'US');
  assert.equal(crowdsec.lookup('203.0.113.5').until, time + 4 * 3_600_000);

  time += 60_000;
  await crowdsec.poll();
  assert.equal(calls[1].url, 'http://lapi:8081/v1/decisions/stream?startup=false');
  assert.equal(crowdsec.lookup('198.51.100.7'), null);
  assert.equal(crowdsec.lookup('203.0.113.9').group, 'manual');
  assert.equal(crowdsec.status.total, 3);

  time += 60_000;
  await crowdsec.poll();
  assert.match(crowdsec.status.lastError, /nekade API-nyckeln/);
  assert.equal(crowdsec.status.total, 3, 'listan finns kvar vid fel');

  time += 60_000;
  await crowdsec.poll();
  assert.equal(calls[3].url, 'http://lapi:8081/v1/decisions/stream?startup=true', 'efter ett fel hämtas hela listan igen');
  assert.equal(crowdsec.status.lastError, null);
  assert.equal(crowdsec.status.total, 1);
  assert.equal(crowdsec.lookup('203.0.113.5').firstSeen, 1_000_000, 'behåller när spärren först sågs');

  // Expired decisions disappear without a new poll.
  time += 4 * 3_600_000;
  assert.equal(crowdsec.lookup('203.0.113.5'), null);
  assert.equal(crowdsec.all().length, 0);
  assert.equal(JSON.stringify(crowdsec.status).includes('hemlig'), false);
});

test('nätverksfel blir ett läsbart fel, inte ett krasch', async () => {
  const crowdsec = createCrowdsec({ url: 'http://lapi:8081', apiKey: 'k', pollSeconds: 60 }, {
    send: async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }); },
  });
  await crowdsec.poll();
  assert.match(crowdsec.status.lastError, /Kunde inte nå CrowdSec på http:\/\/lapi:8081 \(ECONNREFUSED\)/);
  const off = createCrowdsec(null);
  assert.equal(off.status.enabled, false);
  assert.equal(await off.poll(), off.status);
});

test('vyn delar upp spärrar och kopplar ihop dem med sparad trafik', () => {
  const database = new DatabaseSync(':memory:');
  database.exec('CREATE TABLE events (id INTEGER PRIMARY KEY, ts INTEGER, source TEXT, peer TEXT, kind TEXT, action TEXT, hits INTEGER)');
  const now = Date.now();
  const insert = database.prepare('INSERT INTO events (ts, source, peer, kind, action, hits) VALUES (?, ?, ?, ?, ?, ?)');
  insert.run(now - 1000, '203.0.113.5', '203.0.113.5', 'firewall', 'blocked', 4);
  insert.run(now - 500, '198.51.100.7', '198.51.100.7', 'flow', 'unknown', 2);
  insert.run(now - 40 * 86_400_000, '203.0.113.9', '203.0.113.9', 'flow', 'unknown', 1);
  const crowdsec = createCrowdsec({ url: 'http://x', apiKey: 'k', pollSeconds: 60 });
  crowdsec.load([
    { origin: 'crowdsec', scope: 'Ip', value: '203.0.113.5', duration: '4h', scenario: 'crowdsecurity/http-probing' },
    { origin: 'cscli', scope: 'Ip', value: '203.0.113.9', duration: '4h', scenario: 'manual' },
    { origin: 'CAPI', scope: 'Ip', value: '198.51.100.7', duration: '100h', scenario: 'crowdsecurity/ssh-bf' },
    { origin: 'CAPI', scope: 'Ip', value: '198.51.100.8', duration: '100h', scenario: 'crowdsecurity/ssh-bf' },
  ], now);
  const view = createCrowdsecView(database, crowdsec, { retentionDays: 30 }).view(now);
  assert.deepEqual(view.groups, { local: 1, manual: 1, community: 2, lists: 0 });
  assert.equal(view.own.length, 2);
  assert.deepEqual(view.own.find(row => row.ip === '203.0.113.5').seen, { count: 4, hostile: 4, last: now - 1000 });
  assert.equal(view.own.find(row => row.ip === '203.0.113.9').seen, null, 'trafik äldre än lagringstiden räknas inte');
  assert.equal(view.community.total, 2);
  assert.deepEqual(view.community.scenarios, [{ label: 'crowdsecurity/ssh-bf', count: 2 }]);
  assert.equal(view.matchCount, 2);
  assert.deepEqual(view.matches.map(row => row.ip), ['198.51.100.7', '203.0.113.5']);
});
