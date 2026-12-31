// Optional login for the panel. One password (ATLAS_PASSWORD) opens everything; a separate key (ATLAS_API_KEY) only
// opens the blocklist, for scripts and firewalls that cannot log in. Without a password the panel is open, as before.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const cookieName = 'ingress_atlas_session';
const sessionMs = 30 * 86_400_000;
const maxSessions = 200;
const minKeyLength = 16;
// The first wrong guesses are free. After that every new one doubles the wait for that address.
const freeGuesses = 5;
const firstWaitMs = 30_000;
const longestWaitMs = 15 * 60_000;
const forgetMs = 60 * 60_000;

// Hashing first gives both sides the same length, so the comparison takes the same time for every guess.
const digest = value => createHash('sha256').update(value).digest();
const same = (a, b) => timingSafeEqual(digest(a), digest(b));

export function createAuth(database, env, { now = Date.now, log = console.error } = {}) {
  const password = String(env.ATLAS_PASSWORD ?? '').trim();
  const enabled = password !== '';
  let apiKey = String(env.ATLAS_API_KEY ?? '').trim();
  let error = null;
  if (apiKey && apiKey.length < minKeyLength) {
    apiKey = '';
    error = 'ATLAS_API_KEY måste ha minst ' + minKeyLength + ' tecken. Nyckeln är avstängd.';
    log(error);
  }

  database.exec('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)');
  const insert = database.prepare('INSERT OR REPLACE INTO sessions (id, expires) VALUES (?, ?)');
  const erase = database.prepare('DELETE FROM sessions WHERE id = ?');
  // Sessions are kept in memory too, so a full disk cannot stop anyone from logging in.
  const sessions = new Map(database.prepare('SELECT id, expires FROM sessions ORDER BY expires').all().map(row => [row.id, row.expires]));
  const persist = action => {
    try {
      action();
    } catch (failure) {
      log('Inloggning: ' + failure.message);
    }
  };
  // Only this value is stored, never the cookie itself. It depends on the password, so a new password logs everyone out.
  const idOf = token => createHmac('sha256', password).update(token).digest('hex');
  function forget(id) {
    sessions.delete(id);
    persist(() => erase.run(id));
  }

  const guesses = new Map();
  function waitSeconds(address) {
    return Math.max(0, Math.ceil(((guesses.get(address)?.until ?? 0) - now()) / 1000));
  }
  function wrongGuess(address) {
    for (const [other, entry] of guesses) if (now() - entry.last > forgetMs) guesses.delete(other);
    const count = (guesses.get(address)?.count ?? 0) + 1;
    const wait = count < freeGuesses ? 0 : Math.min(longestWaitMs, firstWaitMs * 2 ** (count - freeGuesses));
    guesses.delete(address);
    guesses.set(address, { count, last: now(), until: now() + wait });
    if (guesses.size > 1000) guesses.delete(guesses.keys().next().value);
  }

  function tokenOf(request) {
    for (const part of String(request.headers.cookie ?? '').split(';')) {
      const [name, value] = part.trim().split('=');
      if (name === cookieName && /^[\w-]{43}$/.test(value ?? '')) return value;
    }
    return null;
  }
  // A proxy with HTTPS in front says so; then the cookie must never travel unencrypted.
  const cookie = (request, value, seconds) => cookieName + '=' + value + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + seconds +
    (/^https\b/i.test(request.headers['x-forwarded-proto'] ?? '') ? '; Secure' : '');

  return {
    enabled,
    status: { enabled, apiKey: enabled && apiKey !== '', lastError: error },

    allowed(request) {
      if (!enabled) return true;
      const token = tokenOf(request);
      if (!token) return false;
      const id = idOf(token);
      const expires = sessions.get(id);
      if (expires === undefined) return false;
      if (expires > now()) return true;
      forget(id);
      return false;
    },

    // The key may also be in the address, because a firewall that fetches a list often accepts nothing but an address.
    keyAllowed(request, url) {
      if (!apiKey) return false;
      const given = request.headers['x-api-key'] ?? /^Bearer (.+)$/i.exec(request.headers.authorization ?? '')?.[1] ?? url.searchParams.get('key');
      return typeof given === 'string' && same(given.trim(), apiKey);
    },

    // Returns { cookie } or { status, error }.
    login(request, given) {
      if (!enabled) return { status: 409, error: 'Inget lösenord är valt (ATLAS_PASSWORD).' };
      const address = request.socket.remoteAddress ?? '';
      const wait = waitSeconds(address);
      if (wait) return { status: 429, wait, error: 'För många försök. Vänta ' + (wait > 90 ? Math.ceil(wait / 60) + ' minuter' : wait + ' sekunder') + ' och försök igen.' };
      if (typeof given !== 'string' || !same(given.trim(), password)) {
        wrongGuess(address);
        return { status: 401, error: 'Fel lösenord.' };
      }
      guesses.delete(address);
      for (const [id, expires] of sessions) if (expires <= now() || sessions.size >= maxSessions) forget(id);
      const token = randomBytes(32).toString('base64url');
      const id = idOf(token);
      const expires = now() + sessionMs;
      sessions.set(id, expires);
      persist(() => insert.run(id, expires));
      return { cookie: cookie(request, token, sessionMs / 1000) };
    },

    logout(request) {
      const token = tokenOf(request);
      if (token) forget(idOf(token));
      return cookie(request, '', 0);
    },
  };
}
