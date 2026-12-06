// Optional push notifications to a phone through ntfy (https://ntfy.sh or a self-hosted ntfy server).
// Off unless NTFY_TOPIC is set. Every limit below keeps a busy attack from turning into a flood of pushes.

const minute = 60_000;
const hour = 60 * minute;
const countries = new Intl.DisplayNames(['sv'], { type: 'region' });

function whole(value, fallback, min, max, name) {
  const number = value === undefined || value === '' ? fallback : Number(value);
  if (!Number.isInteger(number) || number < min || number > max) throw new Error(name + ' måste vara ' + min + '–' + max + '.');
  return number;
}

export function notifyConfig(env) {
  const topic = (env.NTFY_TOPIC ?? '').trim();
  if (!topic) return null;
  if (!/^[\w-]{1,64}$/.test(topic)) throw new Error('NTFY_TOPIC får bara innehålla bokstäver a–z, siffror, - och _ (högst 64 tecken).');
  const server = (env.NTFY_URL || 'https://ntfy.sh').trim().replace(/\/+$/, '');
  let url;
  try {
    url = new URL(server);
  } catch {
    throw new Error('NTFY_URL är ingen giltig adress, till exempel https://ntfy.sh.');
  }
  if (!/^https?:$/.test(url.protocol)) throw new Error('NTFY_URL måste börja med http:// eller https://.');
  return {
    server,
    topic,
    token: (env.NTFY_TOKEN ?? '').trim() || null,
    ips: env.NOTIFY_IPS !== '0',
    scanCount: whole(env.NOTIFY_SCAN_COUNT, 20, 0, 100_000, 'NOTIFY_SCAN_COUNT'),
    scanMinutes: whole(env.NOTIFY_SCAN_MINUTES, 10, 1, 1440, 'NOTIFY_SCAN_MINUTES'),
    cooldownMinutes: whole(env.NOTIFY_COOLDOWN_MINUTES, 60, 1, 10_080, 'NOTIFY_COOLDOWN_MINUTES'),
    maxPerHour: whole(env.NOTIFY_MAX_PER_HOUR, 10, 1, 120, 'NOTIFY_MAX_PER_HOUR'),
  };
}

function place(geo) {
  let country = null;
  try {
    country = geo?.country ? countries.of(geo.country) : null;
  } catch {
    country = geo?.country ?? null;
  }
  return [geo?.city, country].filter(Boolean).join(', ') || 'okänd plats';
}

function where(event) {
  const target = event.destination ? event.destination + (event.port ? ':' + event.port : '') : null;
  return [target && 'mot ' + target, event.protocol].filter(Boolean).join(' ');
}

// Bounded map: the oldest entry is dropped once it is full, so memory never grows without limit.
function remember(map, key, value, limit = 5000) {
  map.delete(key);
  map.set(key, value);
  if (map.size > limit) map.delete(map.keys().next().value);
}

export function createNotifier(config, { send = fetch, now = Date.now, log = console.error } = {}) {
  const status = { enabled: Boolean(config), sent: 0, suppressed: 0, failed: 0, lastSent: null, lastError: null };
  if (!config) return { observe() {}, notify: async () => false, status };

  const recentSends = [];
  const lastAlert = new Map();
  const scans = new Map();
  let held = 0;

  async function post(message) {
    const response = await send(config.server, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(config.token && { Authorization: 'Bearer ' + config.token }) },
      body: JSON.stringify({ topic: config.topic, ...message }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error('ntfy svarade ' + response.status);
  }

  // Returns true when a push was queued. A key that alerted within the cooldown, or a full hourly budget, is skipped.
  function notify(key, message, time = now()) {
    if (key) {
      const last = lastAlert.get(key);
      if (last !== undefined && time - last < config.cooldownMinutes * minute) return Promise.resolve(false);
    }
    while (recentSends.length && time - recentSends[0] >= hour) recentSends.shift();
    if (recentSends.length >= config.maxPerHour) {
      held++;
      status.suppressed++;
      return Promise.resolve(false);
    }
    if (key) remember(lastAlert, key, time);
    recentSends.push(time);
    const extra = held ? '\n(' + held + ' fler larm hölls tillbaka för att inte spamma. Se webbpanelen.)' : '';
    held = 0;
    return post({ ...message, message: message.message + extra }).then(() => {
      status.sent++;
      status.lastSent = time;
      return true;
    }, error => {
      status.failed++;
      status.lastError = error.message;
      log('ntfy:', error.message);
      return false;
    });
  }

  function observe(event, geo, time = now()) {
    const remote = event.peer ?? event.source;
    if (event.kind === 'ips' && config.ips) {
      const signature = event.label || 'okänd signatur';
      notify('ips:' + remote + ':' + signature, {
        title: 'IPS-larm: ' + signature.slice(0, 100),
        message: [
          'Från ' + remote + ' (' + place(geo) + (geo?.network ? ', ' + geo.network : '') + ')',
          where(event),
          event.action === 'blocked' ? 'UniFi blockerade trafiken.' : 'UniFi släppte igenom trafiken (endast larm).',
        ].filter(Boolean).join('\n'),
        priority: event.action === 'blocked' ? 3 : 4,
        tags: ['rotating_light'],
      }, time);
    }
    // A scan is many unwanted inbound events from one address within a short window.
    if (!config.scanCount || event.direction !== 'inbound' || (event.action !== 'blocked' && event.kind !== 'ips')) return;
    const window = config.scanMinutes * minute;
    const seen = (scans.get(remote) ?? []).filter(at => time - at < window);
    seen.push(time);
    if (seen.length > config.scanCount) seen.shift();
    remember(scans, remote, seen);
    if (seen.length < config.scanCount) return;
    notify('scan:' + remote, {
      title: 'Upprepade försök från ' + remote,
      message: [
        config.scanCount + ' blockerade försök eller larm inom ' + config.scanMinutes + ' min.',
        'Från ' + place(geo) + (geo?.network ? ', ' + geo.network : ''),
        event.port ? 'Senast mot port ' + event.port + (event.protocol ? ' ' + event.protocol : '') : null,
      ].filter(Boolean).join('\n'),
      priority: 3,
      tags: ['warning'],
    }, time);
  }

  return { observe, notify: (message, time) => notify(null, message, time), status };
}
