const get = id => document.getElementById(id);
const buttons = [...document.querySelectorAll('[data-period]')];
const format = new Intl.NumberFormat('sv-SE');
const countries = new Intl.DisplayNames(['sv'], {type: 'region'});
const clock = new Intl.DateTimeFormat('sv-SE', {timeStyle: 'medium'});
const arcLayer = get('arcs');
const seen = new Set();
let period = '15m';
let revision = 0;
let active = false;

function element(tag, value, className) {
  const item = document.createElement(tag);
  if (value !== undefined) item.textContent = value;
  if (className) item.className = className;
  return item;
}

function svg(tag, attributes) {
  const item = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(attributes)) item.setAttribute(key, value);
  return item;
}

function project(lon, lat) {
  return [500 + lon * (2.68 - .83 * (lat / 90) ** 2), 260 - lat * 2.83];
}

function renderMap({home, points, geo, demo}) {
  const [hx, hy] = project(...home);
  const oldPaths = new Map([...arcLayer.querySelectorAll('path')].map(path => [Number(path.dataset.id), path]));
  const used = new Set();
  const next = new Set();
  const routes = [];
  for (const {id, source, lon, lat, kind} of points) {
    const key = source + ':' + kind;
    if (used.has(key)) continue;
    used.add(key);
    const [x, y] = project(lon, lat);
    const lift = Math.min(115, Math.hypot(x - hx, y - hy) * .32);
    const color = kind === 'ips' ? '#c7a6fd' : '#ffa27e';
    const attributes = {
      d: 'M ' + x + ' ' + y + ' Q ' + ((x + hx) / 2) + ' ' + ((y + hy) / 2 - lift) + ' ' + hx + ' ' + hy,
      class: 'route ' + kind + (period === '15m' && !seen.has(id) ? ' fresh' : ''),
      pathLength: 1, 'data-id': id,
    };
    next.add(id);
    routes.push(oldPaths.get(id) ?? svg('path', attributes), svg('circle', {cx:x,cy:y,r:2.7,fill:color}));
  }
  routes.push(svg('circle', {cx:hx,cy:hy,r:9,fill:'none',stroke:'#62dfd2','stroke-opacity':'.48'}));
  routes.push(svg('circle', {cx:hx,cy:hy,r:4.7,fill:'#78f2da'}));
  // Existing routes stay in the document so their animations don't restart while polling.
  const fragment = document.createDocumentFragment();
  for (const route of routes) {
    if (route.parentNode === arcLayer) continue;
    fragment.append(route);
  }
  for (const item of [...arcLayer.children]) {
    if (!next.has(Number(item.dataset.id))) item.remove();
  }
  arcLayer.append(fragment);
  seen.clear();
  for (const id of next) seen.add(id);
  get('map-count').textContent = used.size ? format.format(used.size) + ' rutter' : '';
  const note = get('map-note');
  note.hidden = Boolean(used.size);
  note.textContent = !geo && !demo ? 'Lägg till GeoLite2 City för kartpunkter' : 'Inga geografiska träffar i perioden';
}

function renderRanking(id, records) {
  const list = get(id);
  if (!records.length) {
    list.replaceChildren(element('li', 'Inga uppgifter', 'muted'));
    return;
  }
  list.replaceChildren(...records.map(({label, count}) => {
    const item = element('li');
    const meter = element('progress');
    meter.value = count;
    meter.max = records[0].count;
    meter.setAttribute('aria-hidden', 'true');
    const title = element('span', id === 'country' ? countries.of(label) : label);
    title.title = title.textContent;
    item.append(title, meter, element('span', format.format(count)));
    return item;
  }));
}

function place(event) {
  return [event.city, event.country ? countries.of(event.country) : null].filter(Boolean).join(', ') || '—';
}

function showEvent(event, demo) {
  const items = Object.entries({
    'Tid': new Date(event.ts).toLocaleString('sv-SE'),
    'Källa': event.source,
    'Destination': event.destination,
    'Geolokalisering': place(event),
    'Nätägare': event.network,
    'Protokoll': event.protocol,
    'Destinationsport': event.port,
    'Typ': event.kind === 'ips' ? 'IPS-blockering' : 'Brandvägg',
    'Regel/signatur': event.label,
  });
  get('detail-items').replaceChildren(...items.flatMap(([label, value]) => [
    element('dt', label), element('dd', value ?? '—'),
  ]));
  const link = get('abuse-link');
  link.hidden = demo;
  if (!demo) link.href = 'https://www.abuseipdb.com/check/' + encodeURIComponent(event.source);
  get('details').showModal();
}

function render(data) {
  const status = get('status');
  status.textContent = data.demo ? 'Demoläge' : data.received ? 'Syslog mottagen' : 'Väntar på syslog';
  status.dataset.state = data.demo || data.received ? 'ok' : 'warning';
  for (const [key, value] of Object.entries(data.totals)) get(key).textContent = format.format(value);
  renderMap(data);
  for (const [key, rows] of Object.entries(data.rankings)) renderRanking(key, rows);
  get('last-seen').textContent = data.lastSeen
    ? format.format(data.stored) + ' sparade sedan start · senast logg ' + clock.format(data.lastSeen)
    : data.demo ? 'Exempeldata' : '';
  get('no-events').hidden = data.events.length !== 0;
  // Preserve focus and the existing rows when a poll returns the same event window.
  const list = get('events');
  const signature = data.events.map(event => event.id).join(',');
  if (list.dataset.events === signature) return;
  list.dataset.events = signature;
  list.replaceChildren(...data.events.map(event => {
    const row = element('tr');
    const ip = element('button', event.source);
    ip.type = 'button';
    ip.addEventListener('click', () => showEvent(event, data.demo));
    const cell = element('td');
    cell.append(ip);
    row.append(element('td', clock.format(event.ts)), cell, element('td', place(event)),
      element('td', event.port ?? '—'), element('td', event.kind === 'ips' ? 'IPS' : 'Brandvägg', 'kind ' + event.kind));
    return row;
  }));
}

async function refresh() {
  if (active) return;
  active = true;
  const requested = revision;
  try {
    const response = await fetch('/api/overview?period=' + period, {signal: AbortSignal.timeout(6000)});
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const data = await response.json();
    if (requested === revision) render(data);
  } catch {
    const status = get('status');
    status.textContent = 'Anslutningen bröts';
    status.dataset.state = 'warning';
  } finally {
    active = false;
    if (requested !== revision) void refresh();
  }
}

for (const button of buttons) button.addEventListener('click', () => {
  if (button.dataset.period === period) return;
  period = button.dataset.period;
  revision++;
  for (const item of buttons) item.setAttribute('aria-pressed', String(item === button));
  void refresh();
});
void refresh();
setInterval(refresh, 3000);
