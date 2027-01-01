import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cleanTopic, createNotifier, notifyConfig, safeNotifyConfig } from '../notify.mjs';

const minute = 60_000;

function setup(env = {}) {
  const sent = [];
  const send = async (url, init) => {
    sent.push({ url, headers: init.headers, body: JSON.parse(init.body) });
    return { ok: true, status: 200 };
  };
  const notifier = createNotifier(notifyConfig({ NTFY_TOPIC: 'atlas-test', ...env }), { send, log() {} });
  return { notifier, sent };
}

const ips = { kind: 'ips', action: 'allowed', direction: 'inbound', source: '203.0.113.9', peer: '203.0.113.9',
  destination: '192.168.1.10', port: 443, protocol: 'TCP', label: 'ET SCAN Suspicious inbound' };
const blocked = { kind: 'firewall', action: 'blocked', direction: 'inbound', source: '198.51.100.7', peer: '198.51.100.7',
  destination: '192.168.1.1', port: 22, protocol: 'TCP' };
const settle = () => new Promise(resolve => setImmediate(resolve));

test('aviseringar är av utan NTFY_TOPIC', () => {
  assert.equal(notifyConfig({}), null);
  const notifier = createNotifier(null);
  notifier.observe(ips, {});
  assert.equal(notifier.status.enabled, false);
});

test('ämnet tvättas från osynliga tecken, typografiska streck och citattecken', () => {
  assert.equal(cleanTopic(' atlas\u2013exempel-123\u200B '), 'atlas-exempel-123');
  assert.equal(cleanTopic('"atlas-exempel-123"'), 'atlas-exempel-123');
  assert.equal(notifyConfig({ NTFY_TOPIC: '\uFEFFatlas-exempel-123' }).topic, 'atlas-exempel-123');
  assert.equal(notifyConfig({ NTFY_TOPIC: 'atlas-exempel-123', NTFY_URL: '' }).server, 'https://ntfy.sh');
});

test('ett felaktigt ämne stänger bara av aviseringar och syns i status', () => {
  const logged = [];
  const { config, error } = safeNotifyConfig({ NTFY_TOPIC: 'atlas-åäö' }, line => logged.push(line));
  assert.equal(config, null);
  assert.match(error, /NTFY_TOPIC/);
  assert.match(logged[0], /avstängda/);
  const notifier = createNotifier(config, { error });
  assert.equal(notifier.status.enabled, false);
  assert.match(notifier.status.lastError, /NTFY_TOPIC/);
});

test('ett send som kastar direkt eller nätverksfel kraschar aldrig', async () => {
  const errors = [];
  for (const send of [
    () => { throw new TypeError('trasig header'); },
    async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }); },
    async () => undefined,
  ]) {
    const notifier = createNotifier(notifyConfig({ NTFY_TOPIC: 'x' }), { send, log() {} });
    assert.equal(await notifier.notify({ title: 't', message: 'm' }), false);
    errors.push(notifier.status.lastError);
  }
  assert.deepEqual(errors, ['trasig header', 'ENOTFOUND', 'ntfy svarade inget']);
});

test('ogiltiga inställningar ger ett tydligt fel', () => {
  assert.throws(() => notifyConfig({ NTFY_TOPIC: 'har mellanslag' }), /NTFY_TOPIC/);
  assert.throws(() => notifyConfig({ NTFY_TOPIC: 'ok', NTFY_URL: 'ftp://x' }), /NTFY_URL/);
  assert.throws(() => notifyConfig({ NTFY_TOPIC: 'ok', NOTIFY_MAX_PER_HOUR: '0' }), /NOTIFY_MAX_PER_HOUR/);
});

test('IPS-larm skickas till ntfy med svensk text, plats och token', async () => {
  const { notifier, sent } = setup({ NTFY_URL: 'https://ntfy.example.org/', NTFY_TOKEN: 'tk_abc' });
  notifier.observe(ips, { country: 'DE', city: 'Frankfurt', network: 'Exempelnät' }, 1000);
  await settle();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].url, 'https://ntfy.example.org');
  // ntfy's JSON publish: POST to the server root with the topic in the body.
  assert.equal(sent[0].body.topic, 'atlas-test');
  assert.equal(sent[0].headers.Authorization, 'Bearer tk_abc');
  assert.equal(sent[0].body.topic, 'atlas-test');
  assert.equal(sent[0].body.title, 'Hot släpptes igenom: ET SCAN Suspicious inbound');
  assert.match(sent[0].body.message, /203\.0\.113\.9 \(Frankfurt, Tyskland, Exempelnät\)/);
  assert.match(sent[0].body.message, /mot 192\.168\.1\.10:443 TCP/);
  assert.equal(notifier.status.sent, 1);
});

test('samma IPS-larm från samma adress skickas bara en gång per timme', async () => {
  const { notifier, sent } = setup();
  for (let i = 0; i < 50; i++) notifier.observe(ips, {}, 1000 + i * minute / 2);
  notifier.observe(ips, {}, 1000 + 61 * minute);
  await settle();
  assert.equal(sent.filter(item => item.body.title.startsWith('Hot')).length, 2);
});

test('en adress som försöker många gånger snabbt ger ett skanningslarm', async () => {
  const { notifier, sent } = setup({ NOTIFY_BLOCKED: '1', NOTIFY_SCAN_COUNT: '5', NOTIFY_SCAN_MINUTES: '10' });
  for (let i = 0; i < 4; i++) notifier.observe(blocked, {}, i * minute);
  await settle();
  assert.equal(sent.length, 0);
  for (let i = 4; i < 40; i++) notifier.observe(blocked, {}, i * 1000 + 4 * minute);
  await settle();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].body.title, 'Upprepade försök från 198.51.100.7');
  assert.match(sent[0].body.message, /5 blockerade försök eller larm inom 10 min/);
});

test('glesa försök räknas inte som skanning, och utgående trafik ignoreras', async () => {
  const { notifier, sent } = setup({ NOTIFY_BLOCKED: '1', NOTIFY_SCAN_COUNT: '3', NOTIFY_SCAN_MINUTES: '1' });
  for (let i = 0; i < 10; i++) notifier.observe(blocked, {}, i * 2 * minute);
  for (let i = 0; i < 10; i++) notifier.observe({ ...blocked, direction: 'outbound' }, {}, 100 * minute + i);
  for (let i = 0; i < 10; i++) notifier.observe({ ...blocked, kind: 'flow', action: 'unknown' }, {}, 200 * minute + i);
  await settle();
  assert.equal(sent.length, 0);
});

test('högst NOTIFY_MAX_PER_HOUR aviseringar per timme, resten nämns i nästa', async () => {
  const { notifier, sent } = setup({ NOTIFY_MAX_PER_HOUR: '3' });
  for (let i = 0; i < 10; i++) notifier.observe({ ...ips, peer: '203.0.113.' + (i + 1) }, {}, 1000 + i);
  await settle();
  assert.equal(sent.length, 3);
  assert.equal(notifier.status.suppressed, 7);
  notifier.observe({ ...ips, peer: '192.0.2.50' }, {}, 1000 + 61 * minute);
  await settle();
  assert.equal(sent.length, 4);
  assert.match(sent[3].body.message, /7 fler larm hölls tillbaka/);
});

test('fel från ntfy stoppar inte appen och syns i status', async () => {
  const notifier = createNotifier(notifyConfig({ NTFY_TOPIC: 'x' }), {
    send: async () => ({ ok: false, status: 403 }), log() {},
  });
  notifier.observe(ips, {}, 1000);
  await settle();
  assert.equal(notifier.status.failed, 1);
  assert.equal(notifier.status.lastError, 'ntfy svarade 403');
});

test('en enhet som laddar upp mycket inom fönstret ger ett uppladdningslarm med enhetens namn', async () => {
  const sent = [];
  const send = async (url, init) => {
    sent.push(JSON.parse(init.body));
    return { ok: true, status: 200 };
  };
  const config = notifyConfig({ NTFY_TOPIC: 'atlas-test', NOTIFY_UPLOAD_MB: '1000', NOTIFY_UPLOAD_MINUTES: '30' });
  const notifier = createNotifier(config, { send, log() {}, nameOf: ip => ip === '192.168.1.57' ? 'NAS' : null });
  const upload = (bytes, time, extra = {}) => notifier.observe({ kind: 'flow', action: 'unknown', direction: 'outbound',
    source: '192.168.1.57', destination: '8.8.8.8', peer: '8.8.8.8', upload: bytes, download: 0, ...extra },
  { country: 'US', network: 'Exempelnät' }, time);
  // 600 MB, then 31 minutes later 600 MB more: never 1000 MB inside 30 minutes.
  upload(600_000_000, 0);
  upload(600_000_000, 31 * minute);
  // Downloads never count.
  notifier.observe({ kind: 'flow', direction: 'inbound', source: '8.8.8.8', destination: '192.168.1.57', peer: '8.8.8.8',
    upload: 0, download: 5_000_000_000 }, {}, 32 * minute);
  await settle();
  assert.equal(sent.length, 0);
  upload(500_000_000, 40 * minute);
  await settle();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].title, 'Stor uppladdning från NAS');
  assert.match(sent[0].message, /NAS \(192\.168\.1\.57\) har laddat upp 1,1 GB de senaste 30 min/);
  assert.match(sent[0].message, /Senast till 8\.8\.8\.8/);
  // Once a day per device: a long backup gives no new push until the next day.
  for (let hours = 1; hours < 24; hours++) upload(2_000_000_000, 40 * minute + hours * 60 * minute);
  await settle();
  assert.equal(sent.length, 1);
  upload(2_000_000_000, 41 * minute + 24 * 60 * minute);
  await settle();
  assert.equal(sent.length, 2);
});

test('uppladdningslarmet går att stänga av med NOTIFY_UPLOAD_MB=0', async () => {
  const { notifier, sent } = setup({ NOTIFY_UPLOAD_MB: '0' });
  notifier.observe({ kind: 'flow', direction: 'outbound', source: '192.168.1.5', destination: '8.8.8.8', peer: '8.8.8.8',
    upload: 9e12, download: 0 }, {}, 0);
  await settle();
  assert.equal(sent.length, 0);
  assert.equal(notifyConfig({ NTFY_TOPIC: 'x' }).uploadMb, 2000);
});

test('det som redan är stoppat ger inget larm, även om antalet försök är inställt', async () => {
  const { notifier, sent } = setup({ NOTIFY_SCAN_COUNT: '20' });
  for (let i = 0; i < 500; i++) notifier.observe(blocked, {}, i * 1000);
  for (let i = 0; i < 50; i++) notifier.observe({ ...ips, action: 'blocked', peer: '203.0.113.' + i }, {}, i * 1000);
  await settle();
  assert.equal(sent.length, 0);
  assert.equal(notifier.status.suppressed, 0, 'och det tar ingen plats från viktiga larm');
  notifier.observe(ips, {}, 600_000);
  await settle();
  assert.equal(sent.length, 1);
  assert.match(sent[0].body.message, /släppte igenom/);

  const all = setup({ NOTIFY_BLOCKED: '1' });
  all.notifier.observe({ ...ips, action: 'blocked' }, {}, 1000);
  await settle();
  assert.equal(all.sent[0].body.title, 'IPS-larm: ET SCAN Suspicious inbound');
});

test('ett larm som inte kom fram skickas igen vid nästa händelse', async () => {
  let works = false;
  let tries = 0;
  const notifier = createNotifier(notifyConfig({ NTFY_TOPIC: 'x' }), { send: async () => { tries++; return { ok: works, status: 500 }; }, log() {} });
  notifier.observe(ips, {}, 1000);
  await settle();
  works = true;
  notifier.observe(ips, {}, 2000);
  await settle();
  notifier.observe(ips, {}, 3000);
  await settle();
  assert.deepEqual([tries, notifier.status.sent, notifier.status.failed], [2, 1, 1]);
});
