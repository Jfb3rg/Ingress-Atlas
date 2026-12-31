import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createAuth } from '../auth.mjs';

const day = 86_400_000;
const request = (headers = {}, address = '192.168.1.20') => ({ headers, socket: { remoteAddress: address } });
const cookieOf = result => result.cookie.split(';')[0];
function setup(env, database = new DatabaseSync(':memory:')) {
  const clock = { now: 1_000_000 };
  const auth = createAuth(database, env, { now: () => clock.now, log: () => {} });
  return { auth, clock, database };
}

test('without a password everything is open and nobody can log in', () => {
  const { auth } = setup({ ATLAS_PASSWORD: '  ' });
  assert.equal(auth.enabled, false);
  assert.equal(auth.allowed(request()), true);
  assert.equal(auth.login(request(), '').status, 409);
});

test('a login lasts 30 days, survives a restart and ends with a new password', () => {
  const { auth, clock, database } = setup({ ATLAS_PASSWORD: 'hemligt ord' });
  assert.equal(auth.allowed(request()), false);
  const result = auth.login(request(), ' hemligt ord ');
  assert.match(result.cookie, /HttpOnly; SameSite=Lax; Max-Age=2592000$/);
  const cookie = 'annan=1; ' + cookieOf(result);
  assert.equal(auth.allowed(request({ cookie })), true);
  assert.equal(auth.allowed(request({ cookie: cookie.slice(0, -1) })), false);

  const stored = database.prepare('SELECT id FROM sessions').all();
  assert.equal(stored.length, 1);
  assert.equal(cookie.includes(stored[0].id), false, 'the cookie itself is never stored');
  assert.equal(setup({ ATLAS_PASSWORD: 'hemligt ord' }, database).auth.allowed(request({ cookie })), true);
  assert.equal(setup({ ATLAS_PASSWORD: 'nytt ord' }, database).auth.allowed(request({ cookie })), false);

  clock.now += 30 * day;
  assert.equal(auth.allowed(request({ cookie })), false);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 0);
});

test('logging out ends that login only', () => {
  const { auth } = setup({ ATLAS_PASSWORD: 'hemligt ord' });
  const [one, two] = [1, 2].map(() => cookieOf(auth.login(request(), 'hemligt ord')));
  assert.match(auth.logout(request({ cookie: one })), /=; .*Max-Age=0$/);
  assert.equal(auth.allowed(request({ cookie: one })), false);
  assert.equal(auth.allowed(request({ cookie: two })), true);
});

test('the cookie is marked Secure behind a proxy with HTTPS', () => {
  const { auth } = setup({ ATLAS_PASSWORD: 'hemligt ord' });
  assert.match(auth.login(request({ 'x-forwarded-proto': 'https' }), 'hemligt ord').cookie, /; Secure$/);
});

test('repeated wrong passwords make that address wait longer and longer', () => {
  const { auth, clock } = setup({ ATLAS_PASSWORD: 'hemligt ord' });
  for (let i = 0; i < 5; i++) assert.equal(auth.login(request(), 'fel').status, 401);
  assert.deepEqual([auth.login(request(), 'hemligt ord').status, auth.login(request(), 'hemligt ord').wait], [429, 30]);
  assert.ok(auth.login(request({}, '192.168.1.31'), 'hemligt ord').cookie, 'other addresses are not affected');
  clock.now += 30_000;
  assert.equal(auth.login(request(), 'fel').status, 401);
  assert.equal(auth.login(request(), 'fel').wait, 60);
  clock.now += 60_000;
  assert.ok(auth.login(request(), 'hemligt ord').cookie);
  assert.equal(auth.login(request(), 'fel').status, 401, 'a correct password starts the count again');
  assert.equal(auth.login(request(), undefined).status, 401);
});

test('logging in works even when the database cannot be written', () => {
  const { auth, database } = setup({ ATLAS_PASSWORD: 'hemligt ord' });
  database.exec('PRAGMA query_only=1');
  const cookie = cookieOf(auth.login(request(), 'hemligt ord'));
  assert.equal(auth.allowed(request({ cookie })), true);
});

test('the key is accepted in a header or the address, and a short key is refused', () => {
  const key = 'k'.repeat(24);
  const { auth } = setup({ ATLAS_PASSWORD: 'hemligt ord', ATLAS_API_KEY: key });
  const url = query => new URL('http://localhost/api/blocklist.txt' + query);
  assert.equal(auth.keyAllowed(request({ 'x-api-key': key }), url('')), true);
  assert.equal(auth.keyAllowed(request({ authorization: 'Bearer ' + key }), url('')), true);
  assert.equal(auth.keyAllowed(request(), url('?key=' + key)), true);
  assert.equal(auth.keyAllowed(request(), url('?key=fel')), false);
  assert.equal(auth.keyAllowed(request(), url('')), false);
  const short = setup({ ATLAS_PASSWORD: 'hemligt ord', ATLAS_API_KEY: 'kort' }).auth;
  assert.equal(short.keyAllowed(request(), url('?key=kort')), false);
  assert.match(short.status.lastError, /16 tecken/);
});
