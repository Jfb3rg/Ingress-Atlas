// "Trender": blocked traffic and IPS alerts in the chosen period against the period just before it,
// and the map's "Angrepp per land" view with one circle per country. Data comes from /api/trends.
(() => {
  const get = id => document.getElementById(id);
  const periodButtons = [...document.querySelectorAll('[data-period]')];
  const modeButtons = [...document.querySelectorAll('[data-map-mode]')];
  const format = new Intl.NumberFormat('sv-SE');
  const percent = new Intl.NumberFormat('sv-SE', {maximumFractionDigits: 0});
  const countryNames = new Intl.DisplayNames(['sv'], {type: 'region'});
  const timeOnly = new Intl.DateTimeFormat('sv-SE', {timeStyle: 'short'});
  const dayHour = new Intl.DateTimeFormat('sv-SE', {weekday: 'short', hour: '2-digit', minute: '2-digit'});
  const dayName = new Intl.DateTimeFormat('sv-SE', {weekday: 'short', day: 'numeric', month: 'short'});
  const dateOnly = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'medium'});
  const before = { '15m': 'kvarten innan', '1h': 'timmen innan', '24h': 'dygnet innan', '7d': 'veckan innan',
    '14d': 'två veckorna innan', '30d': '30 dagarna innan' };
  const labels = { '15m': '15 min', '1h': '1 timme', '24h': '24 timmar', '7d': '7 dagar', '14d': '14 dagar', '30d': '30 dagar' };
  const mapBox = get('map');
  const mapView = get('map-view');
  const bubbleLayer = get('country-bubbles');
  const day = 86_400_000;
  let latest = null;
  let shown = '';
  let zoom = 1;

  const currentPeriod = () => periodButtons.find(button => button.getAttribute('aria-pressed') === 'true')?.dataset.period ?? '15m';
  const country = code => {
    try {
      return code ? countryNames.of(code) : 'Okänt land';
    } catch {
      return code;
    }
  };

  function element(tag, value, className) {
    const item = document.createElement(tag);
    if (value !== undefined && value !== null) item.textContent = value;
    if (className) item.className = className;
    return item;
  }

  function svg(tag, attributes) {
    const item = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [key, value] of Object.entries(attributes)) item.setAttribute(key, value);
    return item;
  }

  // Same projection as the map in app.js.
  function project(lon, lat) {
    return [500 + lon * (2.68 - .83 * (lat / 90) ** 2), 260 - lat * 2.83];
  }

  // Change against the previous period: an arrow and a word, never colour alone.
  function change(now, then) {
    if (then === null || then === undefined) return {text: 'ingen jämförelse', trend: 'none'};
    if (!then && !now) return {text: 'oförändrat', trend: 'flat'};
    if (!then) return {text: 'nytt', trend: 'up'};
    const ratio = (now - then) / then;
    if (Math.abs(ratio) < .005) return {text: '± 0 %', trend: 'flat'};
    return {text: (ratio > 0 ? '▲ ' : '▼ ') + percent.format(Math.abs(ratio) * 100) + ' %', trend: ratio > 0 ? 'up' : 'down'};
  }

  function renderCards(data, period) {
    const cards = [
      ['Angrepp', 'hits', 'Blockeringar och IPS-larm'],
      ['IPS-larm', 'ips', null],
      ['Angripande adresser', 'addresses', format.format(data.current.newAddresses) + ' nya som inte syntes tidigare'],
      ['Länder', 'countries', null],
    ];
    get('trend-cards').replaceChildren(...cards.map(([title, key, extra]) => {
      const card = element('div', undefined, 'card trend-card');
      const now = data.current[key];
      const then = data.previous?.[key] ?? null;
      const delta = change(now, then);
      const line = element('p', undefined, 'trend-change');
      line.dataset.trend = delta.trend;
      line.append(element('b', delta.text));
      if (then !== null) line.append(document.createTextNode(' mot ' + before[period] + ' (' + format.format(then) + ')'));
      card.append(element('span', title), element('strong', format.format(now)), line);
      if (extra) card.append(element('small', extra, 'muted'));
      return card;
    }));
  }

  function bucketLabel(start, size) {
    if (size >= day) return dayName.format(start);
    if (size >= 3_600_000) return dayHour.format(start);
    return timeOnly.format(start);
  }

  function renderChart(data) {
    const rows = data.timeline;
    const width = 600;
    const height = 130;
    const slot = width / rows.length;
    const gap = slot > 8 ? 2 : 1;
    const bar = Math.max(1, slot - gap);
    const top = Math.max(1, ...rows.map(row => Math.max(row.hits, row.previous ?? 0)));
    const y = value => height - 1 - value / top * (height - 4);
    const tip = get('trend-tip');
    const chart = svg('svg', {viewBox: '0 0 ' + width + ' ' + height, class: 'trend-chart', role: 'img'});
    const describe = (row, index) => {
      const ongoing = index === rows.length - 1 ? ' (pågår)' : '';
      return bucketLabel(row.start, data.bucket) + ongoing + ': ' + format.format(row.hits) + ' angrepp' +
        (row.ips ? ', varav ' + format.format(row.ips) + ' IPS-larm' : '') +
        (row.previous === null ? ' · perioden innan saknas' : ' · perioden innan: ' + format.format(row.previous));
    };
    const total = rows.reduce((sum, row) => sum + row.hits, 0);
    chart.setAttribute('aria-label', 'Angrepp per ' + (data.bucket >= day ? 'dag' : 'intervall') + ', totalt ' + format.format(total) +
      '. Högsta stapel ' + format.format(top) + '.');
    for (const fraction of [.5, 1]) {
      chart.append(svg('line', {x1: 0, x2: width, y1: y(top * fraction), y2: y(top * fraction), class: 'trend-grid-line'}));
    }
    chart.append(svg('line', {x1: 0, x2: width, y1: height - .5, y2: height - .5, class: 'host-axis'}));
    rows.forEach((row, index) => {
      const x = index * slot + gap / 2;
      const group = svg('g', {class: 'trend-slot', tabindex: '0'});
      group.append(svg('rect', {x: index * slot, y: 0, width: slot, height, class: 'host-hit'}));
      if (row.hits) {
        const h = Math.max(1.5, height - 1 - y(row.hits));
        const r = Math.min(4, bar / 2, h);
        const topY = height - 1 - h;
        const bottom = height - 1;
        group.append(svg('path', {class: 'trend-bar', d: 'M' + x + ' ' + bottom + 'V' + (topY + r) + 'Q' + x + ' ' + topY + ' ' + (x + r) + ' ' + topY +
          'H' + (x + bar - r) + 'Q' + (x + bar) + ' ' + topY + ' ' + (x + bar) + ' ' + (topY + r) + 'V' + bottom + 'Z'}));
      }
      const show = () => { tip.textContent = describe(row, index); };
      group.addEventListener('pointerenter', show);
      group.addEventListener('focus', show);
      group.addEventListener('click', show);
      chart.append(group);
    });
    // The previous period as a line over the bars, broken where that part is not stored.
    let d = '';
    let open = false;
    rows.forEach((row, index) => {
      if (row.previous === null) {
        open = false;
        return;
      }
      const left = index * slot;
      d += (open ? 'L' : 'M') + left + ' ' + y(row.previous) + 'H' + (left + slot);
      open = true;
    });
    if (d) chart.append(svg('path', {d, class: 'trend-before'}));
    chart.addEventListener('pointerleave', () => { tip.textContent = ''; });
    const busiest = rows.reduce((best, row) => (row.hits > best.hits ? row : best), rows[0]);
    tip.textContent = busiest.hits ? 'Mest: ' + describe(busiest, rows.indexOf(busiest)) : 'Inga angrepp under perioden.';
    const scale = element('div', undefined, 'host-scale muted');
    scale.append(element('span', bucketLabel(rows[0].start, data.bucket)), element('span', 'Högsta stapel ' + format.format(top)),
      element('span', data.bucket >= day ? 'Idag' : 'Nu'));
    get('trend-chart').replaceChildren(chart, scale);
  }

  function renderCountries(data) {
    const rows = data.countries.slice(0, 10);
    get('no-trend-countries').hidden = rows.length !== 0;
    get('trend-country-rows').replaceChildren(...rows.map(row => {
      const tr = element('tr');
      const delta = change(row.hits, row.previous);
      const changeCell = element('td', delta.text, 'num trend-change');
      changeCell.dataset.trend = delta.trend;
      if (row.previous !== null) changeCell.title = 'Perioden innan: ' + format.format(row.previous);
      tr.append(element('td', country(row.country)), element('td', format.format(row.hits), 'num'), changeCell,
        element('td', format.format(row.addresses), 'num'));
      return tr;
    }));
  }

  function renderFoot(data, period) {
    const foot = get('trend-foot');
    if (data.comparable) {
      foot.textContent = 'Jämför de senaste ' + labels[period] + ' med ' + before[period] + '. Linjen i diagrammet visar samma tid perioden innan.';
    } else if (data.previousSince < data.now - data.retentionDays * day) {
      foot.textContent = 'Ingen jämförelse: containern sparar ' + data.retentionDays + ' dagar, så ' + before[period] +
        ' finns inte kvar. Höj RETENTION_DAYS i Unraid om du vill jämföra längre perioder.';
    } else {
      foot.textContent = 'Ingen jämförelse ännu: historiken börjar ' + (data.historyStart ? dateOnly.format(data.historyStart) : 'nu') +
        ', så ' + before[period] + ' är inte sparad i sin helhet.';
    }
    get('trends-note').textContent = 'Blockerat och IPS-larm, ' + labels[period] + ' mot ' + before[period];
  }

  // One circle per country, area proportional to the number of attacks, with a route to home.
  function renderBubbles() {
    if (!latest || mapBox.dataset.mode !== 'countries') return;
    const rows = latest.countries.filter(row => row.lon !== null && row.lat !== null);
    const top = Math.max(1, ...rows.map(row => row.hits));
    const [hx, hy] = project(...latest.home);
    const routes = svg('g', {class: 'country-routes', 'aria-hidden': 'true'});
    const nodes = [];
    rows.forEach((row, index) => {
      const [x, y] = project(row.lon, row.lat);
      if (index < 15) {
        const lift = Math.min(115, Math.hypot(x - hx, y - hy) * .32);
        routes.append(svg('path', {class: 'country-route', d: 'M ' + x + ' ' + y + ' Q ' + ((x + hx) / 2) + ' ' + ((y + hy) / 2 - lift) + ' ' + hx + ' ' + hy}));
      }
      const radius = 4.5 + 22 * Math.sqrt(row.hits / top);
      const name = country(row.country);
      const description = name + ': ' + format.format(row.hits) + ' angrepp från ' + format.format(row.addresses) +
        (row.addresses === 1 ? ' adress' : ' adresser');
      const node = svg('g', {class: 'country-bubble' + (row.ips * 2 >= row.hits ? ' ips' : ''), role: 'button', tabindex: '0', 'aria-label': description});
      node.dataset.x = x;
      node.dataset.y = y;
      node.append(svg('circle', {r: radius}), svg('title', {}));
      node.querySelector('title').textContent = description;
      // Numbers only where they fit, so small circles stay clean.
      if (radius >= 13) {
        const label = svg('text', {'text-anchor': 'middle', 'dominant-baseline': 'central'});
        label.textContent = row.hits >= 10_000 ? format.format(Math.round(row.hits / 1000)) + 'k' : format.format(row.hits);
        node.append(label);
      }
      const open = () => showCountry(row);
      node.addEventListener('click', open);
      node.addEventListener('keydown', event => {
        if (event.key !== 'Enter' && event.key !== ' ') return;
        event.preventDefault();
        open();
      });
      nodes.push({node, radius});
    });
    // Big circles first so smaller ones stay clickable on top.
    nodes.sort((a, b) => b.radius - a.radius);
    bubbleLayer.replaceChildren(routes, ...nodes.map(({node}) => node));
    placeBubbles();
    get('map-count').textContent = rows.length ? format.format(rows.length) + (rows.length === 1 ? ' land' : ' länder') : '';
    const note = get('map-note');
    note.hidden = rows.length !== 0;
    note.textContent = 'Inga blockeringar eller IPS-larm med känd plats under ' + labels[latest.period];
  }

  function placeBubbles() {
    for (const node of bubbleLayer.querySelectorAll('.country-bubble')) {
      node.setAttribute('transform', 'translate(' + node.dataset.x + ' ' + node.dataset.y + ') scale(' + 1 / zoom + ')');
    }
  }

  function showCountry(row) {
    const dialog = get('details');
    get('detail-title').textContent = country(row.country);
    get('marker-choices').hidden = true;
    get('abuse-link').hidden = true;
    const delta = change(row.hits, row.previous);
    const items = [
      ['Angrepp', format.format(row.hits)],
      ['varav IPS-larm', format.format(row.ips)],
      ['Adresser', format.format(row.addresses)],
      ['Perioden innan', row.previous === null ? 'saknas' : format.format(row.previous)],
      ['Förändring', delta.text],
      ['Period', labels[latest.period]],
    ];
    const list = get('detail-items');
    list.hidden = false;
    list.replaceChildren(...items.flatMap(([label, value]) => [element('dt', label), element('dd', value)]));
    if (!dialog.open) dialog.showModal();
  }

  function setMode(mode, save = true) {
    mapBox.dataset.mode = mode;
    for (const button of modeButtons) button.setAttribute('aria-pressed', String(button.dataset.mapMode === mode));
    const countries = mode === 'countries';
    bubbleLayer.hidden = !countries;
    document.querySelector('.country-legend').hidden = !countries;
    document.querySelector('.event-legend').hidden = countries;
    if (save) {
      try {
        localStorage.setItem('ingress-atlas:mapMode', mode);
      } catch {
        // The view still changes when storage is disabled.
      }
    }
    if (countries) renderBubbles();
    else {
      bubbleLayer.replaceChildren();
      // app.js fills these in again on its next poll.
      get('map-count').textContent = '';
      get('map-note').hidden = true;
    }
  }

  async function refresh() {
    const period = currentPeriod();
    try {
      const offset = -new Date().getTimezoneOffset();
      const response = await fetch('/api/trends?period=' + period + '&tz=' + offset, {signal: AbortSignal.timeout(8000)});
      if (!response.ok) return;
      const data = await response.json();
      if (data.period !== currentPeriod()) return;
      const signature = JSON.stringify([period, data.comparable, data.current, data.previous, data.timeline, data.countries]);
      if (signature === shown) return;
      shown = signature;
      latest = data;
      renderCards(data, period);
      renderChart(data);
      renderCountries(data);
      renderFoot(data, period);
      renderBubbles();
    } catch {
      // The overview already shows connection problems; keep the last view until the next poll.
    }
  }

  for (const button of modeButtons) button.addEventListener('click', () => setMode(button.dataset.mapMode));
  mapView.addEventListener('mapview', event => {
    zoom = event.detail.zoom;
    placeBubbles();
  });
  let saved = 'events';
  try {
    saved = localStorage.getItem('ingress-atlas:mapMode') === 'countries' ? 'countries' : 'events';
  } catch {
    // Default view when storage is disabled.
  }
  setMode(saved, false);
  // app.js owns the period buttons; follow their pressed state instead of sharing code with it.
  new MutationObserver(() => void refresh()).observe(document.querySelector('.heading nav'), {
    subtree: true, attributes: true, attributeFilter: ['aria-pressed'],
  });
  setInterval(() => { if (!document.hidden) void refresh(); }, 20000);
  void refresh();
})();
