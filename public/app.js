const get = id => document.getElementById(id);
const buttons = [...document.querySelectorAll('[data-period]')];
const actionButtons = [...document.querySelectorAll('[data-action]')];
const format = new Intl.NumberFormat('sv-SE');
const countries = new Intl.DisplayNames(['sv'], {type: 'region'});
const clock = new Intl.DateTimeFormat('sv-SE', {timeStyle: 'medium'});
const stamp = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'short', timeStyle: 'short'});
const arcLayer = get('arcs');
const markerLayer = get('markers');
const routeNodes = new Map();
const markerNodes = new Map();
const markerEvents = new Map();
let period = choice('period', buttons.map(button => button.dataset.period), '15m');
let action = choice('action', actionButtons.map(button => button.dataset.action), 'all');
const actions = { blocked: 'Blockerat', allowed: 'Tillåtet', unknown: 'Ej klassat' };
const directions = { inbound: 'Inkommande', outbound: 'Utgående' };
let revision = 0;
let active = false;

function choice(key, options, fallback) {
  try {
    const saved = localStorage.getItem('ingress-atlas:' + key);
    if (options.includes(saved)) return saved;
  } catch {
    // The currently selected view still works when storage is disabled.
  }
  return fallback;
}

function remember(key, value) {
  try {
    localStorage.setItem('ingress-atlas:' + key, value);
  } catch {
    // Changing the view should not fail when storage is disabled.
  }
}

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

function pointColor(event) {
  if (event.kind === 'ips') return '#c7a6fd';
  if (event.action === 'allowed') return '#62dfaa';
  return event.action === 'unknown' ? '#77b7f4' : '#ffa27e';
}

function renderMap({home, points, geo, demo}) {
  const [hx, hy] = project(...home);
  const routes = new Set();
  const clusters = new Map();
  for (const point of points) {
    const { remote, lon, lat, kind, action, direction } = point;
    const key = [remote, kind, action, direction].join('/');
    const [x, y] = project(lon, lat);
    const markerKey = [lon.toFixed(2), lat.toFixed(2)].join(',');
    if (!clusters.has(markerKey)) clusters.set(markerKey, {x, y, peers: new Map()});
    const { peers } = clusters.get(markerKey);
    if (!peers.has(remote)) peers.set(remote, point);
    if (routes.has(key)) continue;
    routes.add(key);
    if (routeNodes.has(key)) continue;

    const lift = Math.min(115, Math.hypot(x - hx, y - hy) * .32);
    const [startX, startY, endX, endY] = direction === 'outbound' ? [hx, hy, x, y] : [x, y, hx, hy];
    const d = 'M ' + startX + ' ' + startY + ' Q ' + ((x + hx) / 2) + ' ' + ((y + hy) / 2 - lift) + ' ' + endX + ' ' + endY;
    const route = svg('g', {class:'route-group'});
    const style = 'route ' + kind + ' ' + action;
    route.append(svg('path', {d, class:style}), svg('path', {d, class:style + ' route-pulse', pathLength:1}));
    routeNodes.set(key, route);
    arcLayer.append(route);
  }
  for (const [key, route] of routeNodes) {
    if (routes.has(key)) continue;
    route.remove();
    routeNodes.delete(key);
  }

  if (!markerLayer.querySelector('.home-marker')) {
    markerLayer.append(svg('circle', {cx:hx, cy:hy, r:9, class:'home-marker'}));
    markerLayer.append(svg('circle', {cx:hx, cy:hy, r:4.7, fill:'#78f2da'}));
  }
  for (const [key, old] of markerNodes) {
    if (clusters.has(key)) continue;
    old.remove();
    markerNodes.delete(key);
    markerEvents.delete(key);
  }
  for (const [key, {x, y, peers}] of clusters) {
    const events = [...peers.values()];
    markerEvents.set(key, events);
    let dot = markerNodes.get(key);
    if (!dot) {
      dot = svg('g', {class:'map-marker', transform:'translate(' + x + ' ' + y + ')', tabindex:0, role:'button'});
      dot.append(svg('circle', {r:11, class:'marker-target'}), svg('circle', {r:3.8, class:'marker-dot'}), svg('title', {}));
      dot.addEventListener('click', () => showMarker(markerEvents.get(key), demo));
      dot.addEventListener('keydown', event => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        event.preventDefault();
        showMarker(markerEvents.get(key), demo);
      });
      markerLayer.append(dot);
      markerNodes.set(key, dot);
    }
    const [first] = events;
    const description = events.length === 1 ? (first.network ?? first.remote) + ' · ' + place(first) :
      format.format(events.length) + ' IP-adresser · ' + place(first);
    dot.setAttribute('aria-label', description);
    dot.querySelector('title').textContent = description;
    const center = dot.querySelector('.marker-dot');
    center.setAttribute('fill', pointColor(first));
    center.setAttribute('r', events.length === 1 ? 3.8 : 5.2);
  }

  get('map-count').textContent = routes.size ? format.format(routes.size) + ' rutter' : '';
  const note = get('map-note');
  note.hidden = Boolean(routes.size);
  note.textContent = !geo && !demo ? 'Geodatabasen kunde inte läsas in' : 'Inga kartpunkter för det valda filtret';
}

function showMarker(events, demo) {
  if (!events?.length) return;
  if (events.length === 1) return showEvent(events[0], demo);

  const dialog = get('details');
  const choices = get('marker-choices');
  get('detail-title').textContent = place(events[0]);
  get('detail-items').hidden = true;
  get('abuse-link').hidden = true;
  choices.replaceChildren(...events.map(event => {
    const row = element('li');
    const button = element('button', event.network ? event.remote + ' · ' + event.network : event.remote);
    button.type = 'button';
    button.addEventListener('click', () => showEvent(event, demo));
    row.append(button);
    return row;
  }));
  choices.hidden = false;
  if (!dialog.open) dialog.showModal();
}

function renderRanking(id, records) {
  const list = get(id);
  if (!records.length) {
    list.replaceChildren(element('li', 'Inga uppgifter', 'muted'));
    return;
  }
  list.replaceChildren(...records.map(({label, count, network}) => {
    const item = element('li');
    const meter = element('progress');
    meter.value = count;
    meter.max = records[0].count;
    meter.setAttribute('aria-hidden', 'true');
    const title = element('span', id === 'country' ? countries.of(label) : label);
    title.title = network ? label + ' · ' + network : title.textContent;
    if (network) title.append(element('small', network, 'network-name'));
    item.append(title, meter, element('span', format.format(count)));
    return item;
  }));
}

function place(event) {
  return [event.city, event.country ? countries.of(event.country) : null].filter(Boolean).join(', ') || '—';
}

function showEvent(event, demo) {
  get('detail-title').textContent = 'Händelse';
  get('marker-choices').hidden = true;
  get('detail-items').hidden = false;
  const items = Object.entries({
    'Tid': new Date(event.ts).toLocaleString('sv-SE'),
    'Källa': event.source,
    'Destination': event.destination,
    'Geolokalisering': place(event),
    'Nätägare': event.network,
    'Protokoll': event.protocol,
    'Destinationsport': event.port,
    'Extern IP': event.remote,
    'Riktning': directions[event.direction],
    'Status': actions[event.action],
    'Källa för händelsen': event.kind === 'flow' ? 'IPFIX (urval)' : event.kind === 'ips' ? 'IPS' : 'Brandvägg',
    'Regel/signatur': event.label,
  });
  get('detail-items').replaceChildren(...items.flatMap(([label, value]) => [
    element('dt', label), element('dd', value ?? '—'),
  ]));
  const link = get('abuse-link');
  link.hidden = demo;
  if (!demo) link.href = 'https://www.abuseipdb.com/check/' + encodeURIComponent(event.remote);
  const dialog = get('details');
  if (!dialog.open) dialog.showModal();
}

function render(data) {
  const status = get('status');
  status.textContent = data.demo ? 'Demoläge' : data.flowPackets ? 'IPFIX mottagen' : data.received ? 'Syslog mottagen' :
    data.latestStored ? 'Sparad historik' : 'Väntar på trafikdata';
  status.dataset.state = data.demo || data.received || data.flowPackets || data.latestStored ? 'ok' : 'warning';
  for (const key of ['count', 'blocked', 'allowed', 'unknown']) get(key).textContent = format.format(data.totals[key]);
  get('geo-credit').hidden = data.geoSource !== 'db-ip' && data.asnSource !== 'db-ip';
  const flow = get('flow-status');
  flow.hidden = data.demo;
  const note = [];
  if (data.totals.flows) note.push(format.format(data.totals.flows) + ' IPFIX-flöden i perioden (exporterat urval)');
  else if (!data.flowPackets) note.push('Väntar på NetFlow (IPFIX) från UniFi.');
  if (Number.parseInt(period, 10) > data.retentionDays && period.endsWith('d')) {
    note.push('Containern sparar ' + data.retentionDays + ' dagar. Ändra lagringstiden i Unraid för längre historik.');
  }
  flow.textContent = note.join(' · ');
  renderMap(data);
  for (const [key, rows] of Object.entries(data.rankings)) renderRanking(key, rows);
  get('last-seen').textContent = data.demo ? 'Exempeldata' : data.latestStored
    ? 'Senast sparad ' + stamp.format(data.latestStored) : '';
  get('no-events').hidden = data.events.length !== 0;
  get('no-events').textContent = data.totals.count ? 'Inga händelser för filtret under den valda perioden.' :
    'Inga rapporterade internetflöden eller brandväggshändelser under den valda perioden.';
  // Preserve focus and the existing rows when a poll returns the same event window.
  const list = get('events');
  const signature = period + ':' + data.events.map(event => event.id).join(',');
  if (list.dataset.events === signature) return;
  list.dataset.events = signature;
  list.replaceChildren(...data.events.map(event => {
    const row = element('tr');
    const ip = element('button', event.remote);
    ip.type = 'button';
    ip.addEventListener('click', () => showEvent(event, data.demo));
    const cell = element('td');
    cell.append(ip);
    if (event.network) cell.append(element('small', event.network, 'network-name'));
    const time = period.endsWith('d') ? stamp.format(event.ts) : clock.format(event.ts);
    row.append(element('td', time), cell, element('td', place(event)),
      element('td', event.port ?? '—'), element('td', directions[event.direction]),
      element('td', event.kind === 'ips' ? 'IPS-blockerat' : actions[event.action], 'kind ' + event.kind + ' ' + event.action));
    return row;
  }));
}

async function refresh() {
  if (active) return;
  active = true;
  const requested = revision;
  try {
    const response = await fetch('/api/overview?period=' + period + '&action=' + action, {signal: AbortSignal.timeout(6000)});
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

for (const button of buttons) {
  button.setAttribute('aria-pressed', String(button.dataset.period === period));
  button.addEventListener('click', () => {
    if (button.dataset.period === period) return;
    period = button.dataset.period;
    remember('period', period);
    revision++;
    for (const item of buttons) item.setAttribute('aria-pressed', String(item === button));
    void refresh();
  });
}
for (const button of actionButtons) {
  button.setAttribute('aria-pressed', String(button.dataset.action === action));
  button.addEventListener('click', () => {
    action = button.dataset.action;
    remember('action', action);
    revision++;
    for (const item of actionButtons) item.setAttribute('aria-pressed', String(item === button));
    void refresh();
  });
}

void refresh();
setInterval(refresh, 3000);
