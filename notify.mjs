// Optional push notifications to a phone through ntfy (https://ntfy.sh or a self-hosted ntfy server).
// Off unless NTFY_TOPIC is set. Only what needs attention is sent: a threat UniFi let through, and a device at home that
// suddenly uploads a lot. Attempts the gateway already stopped arrive all day long and stay in the web panel, unless
// NOTIFY_BLOCKED=1 asks for them too.

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;
const countries = new Intl.DisplayNames(['sv'], { type: 'region' });

function whole(value, fallback, min, max, name) {
  const number = value === undefined || value === '' ? fallback : Number(value);
  if (!Number.isInteger(number) || number < min || number > max) throw new Error(name + ' måste vara ' + min + '–' + max + '.');
  return number;
}

// Text copied from a phone or chat often carries invisible characters, typographic dashes or quotes.
// Clean those up so a name that looks right also works.
export function cleanTopic(value) {
  return String(value ?? '')
    .replace(/[\u200B-\u200D\u2060\uFEFF\u00AD]/g, '')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .trim()
    .replace(/^["'\u201C\u201D\u2018\u2019]+|["'\u201C\u201D\u2018\u2019]+$/g, '')
    .trim();
}

export function notifyConfig(env) {
  const topic = cleanTopic(env.NTFY_TOPIC);
  if (!topic) return null;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(topic)) {
    throw new Error('NTFY_TOPIC får bara innehålla bokstäver a–z (utan å, ä, ö), siffror, - och _ (högst 64 tecken).');
  }
  const server = (env.NTFY_URL || 'https://ntfy.sh').trim().replace(/\/+$/, '') || 'https://ntfy.sh';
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
    blocked: String(env.NOTIFY_BLOCKED ?? '').trim() === '1',
    scanCount: whole(env.NOTIFY_SCAN_COUNT, 20, 0, 100_000, 'NOTIFY_SCAN_COUNT'),
    scanMinutes: whole(env.NOTIFY_SCAN_MINUTES, 10, 1, 1440, 'NOTIFY_SCAN_MINUTES'),
    cooldownMinutes: whole(env.NOTIFY_COOLDOWN_MINUTES, 60, 1, 10_080, 'NOTIFY_COOLDOWN_MINUTES'),
    maxPerHour: whole(env.NOTIFY_MAX_PER_HOUR, 10, 1, 120, 'NOTIFY_MAX_PER_HOUR'),
    uploadMb: whole(env.NOTIFY_UPLOAD_MB, 2000, 0, 100_000_000, 'NOTIFY_UPLOAD_MB'),
    uploadMinutes: whole(env.NOTIFY_UPLOAD_MINUTES, 60, 1, 1440, 'NOTIFY_UPLOAD_MINUTES'),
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

const decimal = new Intl.NumberFormat('sv-SE', { maximumFractionDigits: 1 });
// Decimal units (1 GB = 1000 MB), the same as NOTIFY_UPLOAD_MB and the web panel.
export function formatBytes(bytes) {
  const units = ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];
  let value = Math.max(0, Number(bytes) || 0);
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit++;
  }
  return (unit ? decimal.format(value) : String(Math.round(value))) + '\u00a0' + units[unit];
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

// Like notifyConfig, but a bad setting turns notifications off with a logged error instead of stopping the app.
export function safeNotifyConfig(env, log = console.error) {
  try {
    return { config: notifyConfig(env), error: null };
  } catch (error) {
    log('Pushaviseringar är avstängda: ' + error.message);
    return { config: null, error: error.message };
  }
}

export function createNotifier(config, {
  send = fetch, now = Date.now, log = console.error, error = null, nameOf = () => null,
} = {}) {
  const status = { enabled: Boolean(config), sent: 0, suppressed: 0, failed: 0, lastSent: null, lastError: error };
  if (!config) return { observe() {}, notify: async () => false, status };

  const recentSends = [];
  const lastAlert = new Map();
  const scans = new Map();
  // Uploaded bytes per home device, in one-minute buckets: [[minute, bytes], ...] oldest first.
  const uploads = new Map();
  let held = 0;

  // Async so even a synchronous throw from send becomes a handled rejection.
  async function post(message) {
    const response = await send(config.server, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(config.token && { Authorization: 'Bearer ' + config.token }) },
      body: JSON.stringify({ topic: config.topic, ...message }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response?.ok) throw new Error('ntfy svarade ' + (response?.status ?? 'inget'));
  }

  // Returns true when a push was queued. A key that alerted within the cooldown, or a full hourly budget, is skipped.
  function notify(key, message, time = now(), cooldown = config.cooldownMinutes * minute) {
    if (key) {
      const last = lastAlert.get(key);
      if (last !== undefined && time - last < cooldown) return Promise.resolve(false);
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
      // It never reached the phone, so the next event may try again.
      if (key) lastAlert.delete(key);
      status.failed++;
      status.lastError = String(error?.cause?.code ?? error?.message ?? error);
      try {
        log('ntfy:', status.lastError);
      } catch {}
      return false;
    });
  }

  function observe(event, geo, time = now()) {
    try {
      watch(event, geo, time);
    } catch (error) {
      status.lastError = error.message;
    }
  }

  function watch(event, geo, time) {
    const remote = event.peer ?? event.source;
    watchUpload(event, geo, time, remote);
    if (event.kind === 'ips' && config.ips && (event.action !== 'blocked' || config.blocked)) {
      const signature = event.label || 'okänd signatur';
      notify('ips:' + remote + ':' + signature, {
        title: (event.action === 'blocked' ? 'IPS-larm: ' : 'Hot släpptes igenom: ') + signature.slice(0, 100),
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
    if (!config.blocked || !config.scanCount || event.direction !== 'inbound' || (event.action !== 'blocked' && event.kind !== 'ips')) return;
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

  // Alerts when one device at home uploads at least uploadMb within uploadMinutes, for example a sudden cloud
  // backup, or something sending data out that should not.
  function watchUpload(event, geo, time, remote) {
    if (!config.uploadMb || !(event.upload > 0)) return;
    const local = event.direction === 'outbound' ? event.source : event.destination;
    const minuteNow = Math.floor(time / minute);
    const buckets = (uploads.get(local) ?? []).filter(([at]) => minuteNow - at < config.uploadMinutes);
    const last = buckets.at(-1);
    if (last?.[0] === minuteNow) last[1] += event.upload;
    else buckets.push([minuteNow, event.upload]);
    remember(uploads, local, buckets, 1000);
    const total = buckets.reduce((sum, [, bytes]) => sum + bytes, 0);
    if (total < config.uploadMb * 1_000_000) return;
    let name = null;
    try {
      name = nameOf(local);
    } catch {}
    const device = name ? name + ' (' + local + ')' : local;
    notify('upload:' + local, {
      title: 'Stor uppladdning från ' + (name ?? local),
      message: [
        device + ' har laddat upp ' + formatBytes(total) + ' de senaste ' + config.uploadMinutes + ' min.',
        'Senast till ' + remote + ' (' + place(geo) + (geo?.network ? ', ' + geo.network : '') + ')',
        'Larmgräns: ' + formatBytes(config.uploadMb * 1_000_000) + ' per ' + config.uploadMinutes + ' min.',
      ].join('\n'),
      priority: 4,
      tags: ['outbox_tray'],
      // Once a day per device is enough: a nightly backup would otherwise push every hour.
    }, time, Math.max(day, config.cooldownMinutes * minute));
  }

  return { observe, notify: (message, time) => notify(null, message, time), status };
}
