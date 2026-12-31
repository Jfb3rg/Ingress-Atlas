const get = id => document.getElementById(id);
const buttons = [...document.querySelectorAll('[data-period]')];
const actionButtons = [...document.querySelectorAll('[data-action]')];
const format = new Intl.NumberFormat('sv-SE');
const countries = new Intl.DisplayNames(['sv'], {type: 'region'});
const clock = new Intl.DateTimeFormat('sv-SE', {timeStyle: 'medium'});
const stamp = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'short', timeStyle: 'short'});
const mapView = get('map-view');
const labelLayer = get('country-labels');
const arcLayer = get('arcs');
const markerLayer = get('markers');
const zoomIn = get('zoom-in');
const zoomOut = get('zoom-out');
const zoomReset = get('zoom-reset');
const mapWidth = 1000;
const mapHeight = 500;
const maxZoom = 12;
const zoomStep = Math.SQRT2;
const view = { x: 0, y: 0, zoom: 1 };
let labels = [];
let drag;
let homeMarker;
const routeNodes = new Map();
const markerNodes = new Map();
const markerEvents = new Map();
let period = choice('period', buttons.map(button => button.dataset.period), '15m');
let action = choice('action', actionButtons.map(button => button.dataset.action), 'all');
const actions = { blocked: 'Blockerat', allowed: 'Tillåtet', unknown: 'Trafikflöde', reply: 'Sent svar' };
const directions = { inbound: 'Inkommande', outbound: 'Utgående' };
let page = 1;
const columnNames = [...document.querySelectorAll('.history thead th')].map(th => th.textContent);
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

function drawCountryLabels() {
  const scale = mapView.getScreenCTM()?.a;
  if (!scale) return;
  const width = mapWidth / view.zoom;
  const height = mapHeight / view.zoom;
  const labelHeight = 15 / scale;
  const occupied = [];
  labelLayer.setAttribute('font-size', 12 / scale);
  labelLayer.setAttribute('stroke-width', 2.5 / scale);
  for (const {x, y, minZoom, pixelWidth, node} of labels) {
    const halfWidth = (pixelWidth / 2 + 3) / scale;
    const left = x - halfWidth;
    const right = x + halfWidth;
    const top = y - labelHeight / 2;
    const bottom = y + labelHeight / 2;
    const visible = view.zoom >= minZoom &&
      left >= view.x && right <= view.x + width && top >= view.y && bottom <= view.y + height &&
      !occupied.some(box => left < box.right && right > box.left && top < box.bottom && bottom > box.top);
    node.style.display = visible ? '' : 'none';
    if (visible) occupied.push({left, right, top, bottom});
  }
}

async function loadCountryLabels() {
  const response = await fetch('/country-labels.json');
  if (!response.ok) return;
  const measure = document.createElement('canvas').getContext('2d');
  measure.font = '600 12px system-ui, sans-serif';
  labels = (await response.json()).map(([name, lon, lat, priority]) => {
    const [x, y] = project(lon, lat);
    const node = svg('text', {x, y, 'text-anchor':'middle', 'dominant-baseline':'central'});
    node.textContent = name;
    return {x, y, minZoom: 2 ** (priority - 2) / 2, pixelWidth: measure.measureText(name).width, node};
  });
  labelLayer.append(...labels.map(({node}) => node));
  drawCountryLabels();
}

function positionMarker({x, y, node}) {
  node.setAttribute('transform', 'translate(' + x + ' ' + y + ') scale(' + 1 / view.zoom + ')');
  if (!node.classList.contains('map-marker')) return;
  const visible = x >= view.x && x <= view.x + mapWidth / view.zoom &&
    y >= view.y && y <= view.y + mapHeight / view.zoom;
  node.setAttribute('tabindex', visible ? '0' : '-1');
}

function setMapView(zoom, x, y) {
  const width = mapWidth / zoom;
  const height = mapHeight / zoom;
  view.x = Math.max(0, Math.min(mapWidth - width, x));
  view.y = Math.max(0, Math.min(mapHeight - height, y));
  view.zoom = zoom;
  mapView.setAttribute('viewBox', [view.x, view.y, width, height].join(' '));
  mapView.style.setProperty('--map-inverse-zoom', 1 / zoom);
  mapView.toggleAttribute('data-zoomed', zoom > 1);
  zoomIn.disabled = zoom >= maxZoom;
  zoomOut.disabled = zoom <= 1;
  zoomReset.disabled = zoom <= 1;
  for (const marker of markerNodes.values()) positionMarker(marker);
  if (homeMarker) positionMarker(homeMarker);
  drawCountryLabels();
  // trends.js draws the per-country circles and keeps them the same size on screen.
  mapView.dispatchEvent(new CustomEvent('mapview', {detail: {...view}}));
}

function zoomMap(factor, x = view.x + mapWidth / view.zoom / 2, y = view.y + mapHeight / view.zoom / 2) {
  const zoom = Math.min(maxZoom, Math.max(1, view.zoom * factor));
  const ratio = view.zoom / zoom;
  setMapView(zoom, x - (x - view.x) * ratio, y - (y - view.y) * ratio);
}

function mapPoint(event) {
  return new DOMPoint(event.clientX, event.clientY).matrixTransform(mapView.getScreenCTM().inverse());
}

zoomIn.addEventListener('click', () => zoomMap(zoomStep));
zoomOut.addEventListener('click', () => zoomMap(1 / zoomStep));
zoomReset.addEventListener('click', () => setMapView(1, 0, 0));
mapView.addEventListener('wheel', event => {
  if ((!event.ctrlKey && !event.metaKey) || !event.deltaY) return;
  event.preventDefault();
  const {x, y} = mapPoint(event);
  zoomMap(event.deltaY < 0 ? zoomStep : 1 / zoomStep, x, y);
}, {passive:false});
mapView.addEventListener('keydown', event => {
  if (event.target !== mapView) return;
  const pan = {ArrowLeft:[-1, 0], ArrowRight:[1, 0], ArrowUp:[0, -1], ArrowDown:[0, 1]}[event.key];
  if (pan) {
    setMapView(view.zoom, view.x + pan[0] * 60 / view.zoom, view.y + pan[1] * 60 / view.zoom);
  } else if (event.key === '+' || event.key === '=') {
    zoomMap(zoomStep);
  } else if (event.key === '-') {
    zoomMap(1 / zoomStep);
  } else {
    return;
  }
  event.preventDefault();
});
// Two fingers on a touch screen zoom the map around the point between them.
const touches = new Map();
let pinch;

function pinchState() {
  const [a, b] = [...touches.values()];
  return {distance: Math.hypot(a.x - b.x, a.y - b.y) || 1, clientX: (a.x + b.x) / 2, clientY: (a.y + b.y) / 2};
}

function endTouch(event) {
  touches.delete(event.pointerId);
  if (touches.size < 2) pinch = undefined;
}

mapView.addEventListener('pointerdown', event => {
  if (event.pointerType === 'touch' && !event.target.closest('.map-marker')) {
    touches.set(event.pointerId, {x:event.clientX, y:event.clientY});
    if (touches.size === 2) {
      drag = undefined;
      mapView.removeAttribute('data-dragging');
      pinch = {...pinchState(), zoom:view.zoom};
      for (const id of touches.keys()) {
        try { mapView.setPointerCapture(id); } catch { /* The finger may already have lifted. */ }
      }
      event.preventDefault();
      return;
    }
  }
  if (view.zoom <= 1 || drag || pinch || event.button !== 0 || event.target.closest('.map-marker')) return;
  const scale = mapView.getScreenCTM().a;
  drag = {id:event.pointerId, x:event.clientX, y:event.clientY, left:view.x, top:view.y, scale};
  mapView.setPointerCapture(event.pointerId);
  mapView.setAttribute('data-dragging', '');
});
mapView.addEventListener('pointermove', event => {
  if (touches.has(event.pointerId)) touches.set(event.pointerId, {x:event.clientX, y:event.clientY});
  if (pinch && touches.size === 2) {
    const now = pinchState();
    const {x, y} = mapPoint(now);
    zoomMap(pinch.zoom * now.distance / pinch.distance / view.zoom, x, y);
    return;
  }
  if (drag?.id !== event.pointerId) return;
  setMapView(view.zoom, drag.left - (event.clientX - drag.x) / drag.scale,
    drag.top - (event.clientY - drag.y) / drag.scale);
});
mapView.addEventListener('pointerup', endTouch);
mapView.addEventListener('pointercancel', endTouch);
mapView.addEventListener('lostpointercapture', event => {
  if (drag?.id !== event.pointerId) return;
  drag = undefined;
  mapView.removeAttribute('data-dragging');
});
new ResizeObserver(drawCountryLabels).observe(mapView);
void loadCountryLabels().catch(error => console.warn('Kunde inte läsa kartans landsnamn', error));

// The land shapes are drawn inline (not as an <image>) so CSS can colour them for each theme.
async function loadWorld() {
  const response = await fetch('/world.svg');
  if (!response.ok) return;
  const file = new DOMParser().parseFromString(await response.text(), 'image/svg+xml');
  const land = file.querySelector('svg > g');
  const image = mapView.querySelector('image');
  if (!land || !image) return;
  land.setAttribute('class', 'land');
  land.setAttribute('aria-hidden', 'true');
  image.replaceWith(document.importNode(land, true));
}
void loadWorld().catch(error => console.warn('Kunde inte rita världskartan', error));

// Marker colours live in style.css so they follow the light and dark themes.
function pointClass(event) {
  return 'marker-dot ' + (event.kind === 'ips' ? 'ips' : event.action);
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

  if (!homeMarker) {
    const node = svg('g', {'aria-hidden':true});
    node.append(svg('circle', {r:9, class:'home-marker'}), svg('circle', {r:4.7, class:'home-dot'}));
    homeMarker = {x:hx, y:hy, node};
    positionMarker(homeMarker);
    markerLayer.append(node);
  }
  for (const [key, old] of markerNodes) {
    if (clusters.has(key)) continue;
    old.node.remove();
    markerNodes.delete(key);
    markerEvents.delete(key);
  }
  for (const [key, {x, y, peers}] of clusters) {
    const events = [...peers.values()];
    markerEvents.set(key, events);
    let dot = markerNodes.get(key)?.node;
    if (!dot) {
      dot = svg('g', {class:'map-marker', role:'button'});
      dot.append(svg('circle', {r:11, class:'marker-target'}), svg('circle', {r:3.8, class:'marker-dot'}), svg('title', {}));
      dot.addEventListener('click', () => showMarker(markerEvents.get(key), demo));
      dot.addEventListener('keydown', event => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        event.preventDefault();
        showMarker(markerEvents.get(key), demo);
      });
      markerLayer.append(dot);
      const marker = {x, y, node:dot};
      markerNodes.set(key, marker);
      positionMarker(marker);
    }
    const [first] = events;
    const description = events.length === 1 ? (first.network ?? first.remote) + ' · ' + place(first) :
      format.format(events.length) + ' IP-adresser · ' + place(first);
    dot.setAttribute('aria-label', description);
    dot.querySelector('title').textContent = description;
    const center = dot.querySelector('.marker-dot');
    center.setAttribute('class', pointClass(first));
    center.setAttribute('r', events.length === 1 ? 3.8 : 5.2);
  }

  // In the per-country view trends.js writes the count and the note.
  if (get('map').dataset.mode !== 'events') return;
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
    const title = element('span', id === 'source' ? undefined : id === 'country' ? countries.of(label) : label);
    if (id === 'source') title.append(hostButton(label));
    title.title = network ? label + ' · ' + network : label;
    if (network) title.append(element('small', network, 'network-name'));
    item.append(title, meter, element('span', format.format(count)));
    return item;
  }));
}

function place(event) {
  return [event.city, event.country ? countries.of(event.country) : null].filter(Boolean).join(', ') || '—';
}

function detailValue(node) {
  const value = element('dd');
  value.append(node);
  return value;
}

function showEvent(event, demo) {
  get('detail-title').textContent = 'Händelse';
  get('marker-choices').hidden = true;
  get('detail-items').hidden = false;
  const items = Object.entries({
    'Tid': event.hits > 1 ? 'Timmen från ' + new Date(event.ts).toLocaleString('sv-SE') :
      new Date(event.ts).toLocaleString('sv-SE'),
    'Antal flöden': event.hits > 1 ? format.format(event.hits) : null,
    'Enhet': event.local ? hostButton(event.local, event.deviceName ? event.deviceName + ' (' + event.local + ')' : event.local) : null,
    'Källa': event.source,
    'Destination': event.destination,
    'Geolokalisering': place(event),
    'Nätägare': event.network,
    'Protokoll': event.protocol,
    'Destinationsport': event.port,
    'Extern IP': event.remote ? hostButton(event.remote) : null,
    'Riktning': directions[event.direction],
    'Status': actions[event.action],
    'Källa för händelsen': event.kind === 'flow' ? 'IPFIX (urval)' : event.kind === 'ips' ? 'IPS' : 'Brandvägg',
    'Regel/signatur': event.label,
  }).filter(([label, value]) => label !== 'Antal flöden' || value !== null);
  get('detail-items').replaceChildren(...items.flatMap(([label, value]) => [
    element('dt', label), value instanceof Node ? detailValue(value) : element('dd', value ?? '—'),
  ]));
  const link = get('abuse-link');
  link.hidden = demo;
  if (!demo) link.href = 'https://www.abuseipdb.com/check/' + encodeURIComponent(event.remote);
  const dialog = get('details');
  if (!dialog.open) dialog.showModal();
}

function renderVersion(version) {
  const label = get('version');
  if (!version || label.dataset.version === version) return;
  label.dataset.version = version;
  label.textContent = ' · ' + (/^\d/.test(version) ? 'v' + version : version);
  label.title = 'Version ' + version;
  label.hidden = false;
}

function renderPager(data) {
  const pages = Math.max(1, Math.ceil(data.eventRows / data.pageSize));
  get('pager').hidden = pages <= 1;
  get('page-first').disabled = page <= 1;
  get('page-prev').disabled = page <= 1;
  get('page-next').disabled = page >= pages;
  const first = (page - 1) * data.pageSize + 1;
  const last = first + data.events.length - 1;
  get('page-info').textContent = 'Sida ' + format.format(page) + ' av ' + format.format(pages) +
    (data.events.length ? ' · rad ' + format.format(first) + '–' + format.format(last) + ' av ' + format.format(data.eventRows) : '');
  // New events can shrink the window (old rows age out), so step back if this page went empty.
  if (page > pages) goToPage(pages);
}

function goToPage(next) {
  if (next === page || next < 1) return;
  page = next;
  revision++;
  void refresh();
}

const shortClock = new Intl.DateTimeFormat('sv-SE', {timeStyle: 'short'});
const dayOnly = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'short'});

// Today's times are shown as a clock time only; older ones with the date.
function when(time) {
  return dayOnly.format(time) === dayOnly.format(Date.now()) ? shortClock.format(time) : stamp.format(time);
}

function count(value, one, many) {
  return format.format(value) + ' ' + (value === 1 ? one : many);
}

// The bar under the header: what the app is receiving right now, from UniFi's API and from IPFIX.
function renderStatusBar(data) {
  const bar = get('flow-status');
  bar.hidden = data.demo;
  if (data.demo) return;
  const items = [];
  const add = (title, text, state = 'ok') => {
    const item = element('span', undefined, 'status-item');
    item.dataset.state = state;
    item.append(element('strong', title), document.createTextNode(' ' + text));
    items.push(item);
  };
  const api = data.unifiApi;
  if (api?.enabled) {
    if (api.lastError) add('UniFi API', 'fel: ' + api.lastError, 'warning');
    else if (!api.lastOk) add('UniFi API', 'ansluter…', 'waiting');
    else {
      const parts = ['hämtat ' + when(api.lastOk)];
      parts.push(api.lastNew ? count(api.lastNew, 'ny blockering', 'nya blockeringar') + ' i senaste hämtningen'
        : 'inga nya blockeringar i senaste hämtningen');
      parts.push(count(api.blocked, 'ny', 'nya') + ' sedan appen startade ' + when(api.started));
      if (api.stored) parts.push(count(api.stored.flows, 'blockerat flöde', 'blockerade flöden') + ' från UniFi sparade');
      add('UniFi API', parts.join(' · '));
      const backfill = api.backfill;
      if (backfill && !backfill.done && backfill.fetchedFrom) {
        const done = Math.min(backfill.days, Math.floor((api.lastPoll - backfill.fetchedFrom) / 86_400_000));
        add('Historik', 'hämtar äldre blockeringar: ' + format.format(done) + ' av ' + format.format(backfill.days) + ' dagar klara', 'waiting');
      }
      if (api.skipped) add('Obs', count(api.skipped, 'blockering', 'blockeringar') + ' från UniFi kunde inte visas (t.ex. bara lokala adresser)', 'waiting');
    }
  } else if (api) {
    add('UniFi API', 'av. Lägg till variabeln UNIFI_API_KEY i Unraid för att se UniFis blockeringar.', 'warning');
  }
  if (data.totals.flows) add('IPFIX', count(data.totals.flows, 'flöde', 'flöden') + ' i perioden (exporterat urval)');
  else if (!data.flowPackets) add('IPFIX', 'väntar på NetFlow från UniFi', 'waiting');
  if (Number.parseInt(period, 10) > data.retentionDays && period.endsWith('d')) {
    add('Lagring', 'containern sparar ' + data.retentionDays + ' dagar. Ändra lagringstiden i Unraid för längre historik.', 'warning');
  }
  get('flow-items').replaceChildren(...items);
}

function render(data) {
  renderVersion(data.version);
  get('logout').hidden = !data.login;
  get('unlocked').hidden = data.login || data.demo;
  const status = get('status');
  status.textContent = data.demo ? 'Demoläge' : data.flowPackets ? 'IPFIX mottagen' : data.received ? 'Syslog mottagen' :
    data.latestStored ? 'Sparad historik' : 'Väntar på trafikdata';
  status.dataset.state = data.demo || data.received || data.flowPackets || data.latestStored ? 'ok' : 'warning';
  for (const key of ['count', 'blocked', 'unknown']) get(key).textContent = format.format(data.totals[key]);
  get('geo-credit').hidden = data.geoSource !== 'db-ip' && data.asnSource !== 'db-ip';
  renderStatusBar(data);
  renderMap(data);
  for (const [key, rows] of Object.entries(data.rankings)) renderRanking(key, rows);
  get('last-seen').textContent = data.demo ? 'Exempeldata' : data.latestStored
    ? 'Senast sparad ' + stamp.format(data.latestStored) : '';
  renderPager(data);
  get('no-events').hidden = data.events.length !== 0;
  get('no-events').textContent = data.totals.count ? 'Inga händelser för filtret under den valda perioden.' :
    'Inga rapporterade internetflöden eller brandväggshändelser under den valda perioden.';
  // Preserve focus and the existing rows when a poll returns the same event window.
  const list = get('events');
  const signature = period + ':' + page + ':' + data.events.map(event => event.id).join(',');
  if (list.dataset.events === signature) return;
  list.dataset.events = signature;
  list.replaceChildren(...data.events.map(event => {
    const row = element('tr');
    const cell = element('td');
    cell.append(hostButton(event.remote));
    if (event.network) cell.append(element('small', event.network, 'network-name'));
    // The time opens the single event; addresses and devices open their detail view.
    const time = element('button', period.endsWith('d') ? stamp.format(event.ts) : clock.format(event.ts), 'event-time');
    time.type = 'button';
    time.title = 'Visa händelsen';
    time.addEventListener('click', () => showEvent(event, data.demo));
    const timeCell = element('td');
    timeCell.append(time);
    row.append(timeCell, deviceCell(event), cell, element('td', place(event)),
      element('td', event.port ?? '—'), element('td', directions[event.direction]),
      element('td', event.kind === 'ips' ? (event.action === 'allowed' ? 'IPS-larm' : 'IPS-blockerat') : actions[event.action], 'kind ' + event.kind + ' ' + event.action));
    // Phones show each row as a small card; the column names come along as labels.
    for (const [index, td] of [...row.children].entries()) td.dataset.label = columnNames[index] ?? '';
    return row;
  }));
}

function deviceCell(event) {
  const cell = element('td', event.local ? undefined : '—', 'device-cell');
  if (!event.local) return cell;
  const button = hostButton(event.local, event.deviceName ?? event.local);
  if (event.deviceName) button.title = event.local;
  cell.append(button);
  return cell;
}

// public/host.js opens the detail view for any element with data-host.
function hostButton(ip, text = ip) {
  const button = element('button', text, 'host-link');
  button.type = 'button';
  button.dataset.host = ip;
  return button;
}

// Decimal units (1 GB = 1000 MB), the same as the upload alert.
const decimal = new Intl.NumberFormat('sv-SE', {maximumFractionDigits: 1});
function formatBytes(bytes) {
  const units = ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];
  let value = Math.max(0, Number(bytes) || 0);
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit++;
  }
  return (unit ? decimal.format(value) : String(Math.round(value))) + '\u00a0' + units[unit];
}

const sortButtons = [...document.querySelectorAll('[data-device-sort]')];
let deviceSort = 'events';
try {
  if (localStorage.getItem('ingress-atlas:deviceSort') === 'data') deviceSort = 'data';
} catch {}
for (const button of sortButtons) {
  button.setAttribute('aria-pressed', String(button.dataset.deviceSort === deviceSort));
  button.addEventListener('click', () => {
    deviceSort = button.dataset.deviceSort;
    for (const other of sortButtons) other.setAttribute('aria-pressed', String(other === button));
    try {
      localStorage.setItem('ingress-atlas:deviceSort', deviceSort);
    } catch {}
    void refreshDevices(revision);
  });
}

const openDevices = new Set();
function renderDevices(list) {
  const target = get('devices');
  const signature = JSON.stringify(list) + [...openDevices].join(',') + deviceSort;
  if (target.dataset.signature === signature) return;
  target.dataset.signature = signature;
  get('no-devices').hidden = list.length !== 0;
  get('device-count').textContent = list.length ? format.format(list.length) + (list.length === 1 ? ' enhet' : ' enheter') : '';
  const byData = deviceSort === 'data';
  const amount = device => byData ? device.upload + device.download : device.count;
  const top = Math.max(1, ...list.map(amount));
  target.replaceChildren(...list.map(device => {
    const item = element('li', undefined, 'device');
    const head = element('div', undefined, 'device-head');
    const title = element('strong');
    title.append(hostButton(device.ip, device.name ?? device.ip));
    title.title = device.ip;
    const who = element('div', undefined, 'device-name');
    who.append(title, element('small', device.name ? device.ip : 'Namnlös enhet', 'network-name'));
    const meter = element('progress');
    meter.value = amount(device);
    meter.max = top;
    meter.setAttribute('aria-hidden', 'true');
    const numbers = element('span', format.format(device.count) + ' händelser · ' +
      format.format(device.countries) + (device.countries === 1 ? ' land' : ' länder'), 'device-numbers');
    if (device.upload || device.download) {
      const volume = element('span', '↑ ' + formatBytes(device.upload) + ' · ↓ ' + formatBytes(device.download), 'device-volume');
      volume.title = 'Uppladdat ' + formatBytes(device.upload) + ', nedladdat ' + formatBytes(device.download);
      numbers.append(volume);
    }
    if (device.blocked) numbers.append(element('span', format.format(device.blocked) + ' blockerade', 'device-blocked'));
    head.append(who, meter, numbers);
    const expanded = openDevices.has(device.ip);
    const shown = expanded ? device.countryList : device.countryList.slice(0, 6);
    const chips = element('ul', undefined, 'country-chips');
    chips.setAttribute('aria-label', 'Länder för ' + (device.name ?? device.ip));
    chips.replaceChildren(...shown.map(row => {
      const chip = element('li', countries.of(row.country) + ' ', row.blocked ? 'has-blocked' : '');
      chip.append(element('b', format.format(row.count)));
      chip.title = format.format(row.count) + ' händelser' + (row.blocked ? ', varav ' + format.format(row.blocked) + ' blockerade' : '');
      return chip;
    }));
    if (device.countryList.length > 6) {
      const more = element('button', expanded ? 'Visa färre' : '+' + format.format(device.countryList.length - 6) + ' till', 'chip-more');
      more.type = 'button';
      more.setAttribute('aria-expanded', String(expanded));
      more.addEventListener('click', () => {
        if (openDevices.has(device.ip)) openDevices.delete(device.ip);
        else openDevices.add(device.ip);
        renderDevices(list);
      });
      const wrap = element('li');
      wrap.append(more);
      chips.append(wrap);
    }
    if (!device.countryList.length) chips.append(element('li', 'Okänt land', 'muted'));
    item.append(head, chips);
    return item;
  }));
}

async function refreshDevices(requested) {
  try {
    const sort = deviceSort;
    const response = await fetch('/api/devices?period=' + period + '&action=' + action + '&sort=' + sort, {signal: AbortSignal.timeout(6000)});
    if (!response.ok) return;
    const data = await response.json();
    if (requested === revision && sort === deviceSort) renderDevices(data.devices);
  } catch {
    // The overview request reports connection problems.
  }
}

async function refresh() {
  if (active) return;
  active = true;
  const requested = revision;
  void refreshDevices(requested);
  try {
    const response = await fetch('/api/overview?period=' + period + '&action=' + action + '&page=' + page, {signal: AbortSignal.timeout(6000)});
    // Logged out, here or by a new password: the start page now shows the login.
    if (response.status === 401) return location.reload();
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
    page = 1;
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
    page = 1;
    revision++;
    for (const item of actionButtons) item.setAttribute('aria-pressed', String(item === button));
    void refresh();
  });
}

get('page-first').addEventListener('click', () => goToPage(1));
get('page-prev').addEventListener('click', () => goToPage(page - 1));
get('page-next').addEventListener('click', () => goToPage(page + 1));

void refresh();
get('logout').addEventListener('click', async () => {
  try {
    await fetch('/api/logout', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}', signal: AbortSignal.timeout(6000)});
  } finally {
    location.reload();
  }
});
setInterval(refresh, 3000);
