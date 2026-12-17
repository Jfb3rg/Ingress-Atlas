// Detail view for one address. Any element with data-host="<ip>" opens it: device names and IP addresses
// in the event list, the device view, the top lists and the map dialog.
(() => {
  const get = id => document.getElementById(id);
  const dialog = get('host');
  const format = new Intl.NumberFormat('sv-SE');
  const regions = new Intl.DisplayNames(['sv'], {type: 'region'});
  const stamp = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'medium', timeStyle: 'short'});
  const dayName = new Intl.DateTimeFormat('sv-SE', {day: 'numeric', month: 'short'});
  const history = [];
  let current = null;
  let request = 0;
  let statusTimer;

  const country = code => {
    try {
      return code ? regions.of(code) : null;
    } catch {
      return code;
    }
  };
  const count = (value, one, many) => format.format(value) + ' ' + (value === 1 ? one : many);
  // formatBytes comes from app.js, which loads first.
  const volume = row => row.upload || row.download ? '↑ ' + formatBytes(row.upload) + ' · ↓ ' + formatBytes(row.download) : null;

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

  // A button that opens another address inside the same dialog.
  function hostButton(ip, text) {
    const button = element('button', text ?? ip, 'host-link');
    button.type = 'button';
    button.dataset.host = ip;
    return button;
  }

  function say(text) {
    const status = get('host-status');
    status.textContent = text;
    clearTimeout(statusTimer);
    statusTimer = setTimeout(() => { status.textContent = ''; }, 4000);
  }

  // The panel is usually opened over plain http on the LAN, where navigator.clipboard is missing.
  async function copy(text) {
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error('no clipboard');
      await navigator.clipboard.writeText(text);
    } catch {
      const area = element('textarea', text);
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      dialog.append(area);
      area.select();
      const ok = document.execCommand('copy');
      area.remove();
      if (!ok) return say('Kunde inte kopiera. Markera adressen och kopiera för hand.');
    }
    say(text + ' kopierad.');
  }

  function link(text, href) {
    const item = element('a', text, 'host-action');
    item.href = href;
    item.target = '_blank';
    item.rel = 'noopener noreferrer';
    return item;
  }

  // Bars per day; blocked and IPS traffic sits at the bottom so it is easy to compare between days.
  function timeline(days) {
    const width = 300;
    const height = 70;
    const slot = width / days.length;
    const bar = slot - 2;
    const top = Math.max(1, ...days.map(row => row.count));
    const chart = svg('svg', {viewBox: '0 0 ' + width + ' ' + height, class: 'host-chart', role: 'img'});
    const tip = get('host-tip');
    const describe = row => dayName.format(row.day) + ': ' + count(row.count, 'händelse', 'händelser') +
      (row.hostile ? ', varav ' + format.format(row.hostile) + ' blockerade eller IPS' : '') +
      (volume(row) ? ' (' + volume(row) + ')' : '');
    chart.setAttribute('aria-label', 'Trafik per dag de senaste ' + days.length + ' dagarna. Mest: ' + format.format(top) + ' händelser på en dag.');
    chart.append(svg('line', {x1: 0, x2: width, y1: height - .5, y2: height - .5, class: 'host-axis'}));
    days.forEach((row, index) => {
      const x = index * slot + 1;
      const group = svg('g', {class: 'host-day', tabindex: row.count ? '0' : '-1'});
      group.append(svg('rect', {x: index * slot, y: 0, width: slot, height, class: 'host-hit'}));
      const total = row.count / top * (height - 2);
      const hostile = row.hostile / top * (height - 2);
      const other = total - hostile;
      // Rounded top on the highest segment only; a 2 px gap separates the two parts.
      const segment = (y, h, cls, rounded) => {
        if (h <= 0) return;
        const r = rounded ? Math.min(4, bar / 2, h) : 0;
        const bottom = y + h;
        group.append(svg('path', {class: cls, d: 'M' + x + ' ' + bottom + 'V' + (y + r) + 'Q' + x + ' ' + y + ' ' + (x + r) + ' ' + y +
          'H' + (x + bar - r) + 'Q' + (x + bar) + ' ' + y + ' ' + (x + bar) + ' ' + (y + r) + 'V' + bottom + 'Z'}));
      };
      const minimum = h => (h > 0 ? Math.max(1.5, h) : 0);
      const hostileHeight = minimum(hostile);
      segment(height - hostileHeight - 1, hostileHeight, 'host-bar hostile', other <= 0);
      const otherHeight = other > 0 ? Math.max(1.5, other - (hostile > 0 ? 2 : 0)) : 0;
      segment(height - 1 - hostileHeight - (hostile > 0 ? 2 : 0) - otherHeight, otherHeight, 'host-bar', true);
      const show = () => { tip.textContent = describe(row); };
      group.addEventListener('pointerenter', show);
      group.addEventListener('focus', show);
      group.addEventListener('click', show);
      chart.append(group);
    });
    chart.addEventListener('pointerleave', () => { tip.textContent = ''; });
    const busiest = days.reduce((best, row) => (row.count > best.count ? row : best), days[0]);
    tip.textContent = busiest.count ? 'Mest trafik ' + describe(busiest) : 'Ingen trafik sparad de senaste ' + days.length + ' dagarna.';
    const scale = element('div', undefined, 'host-scale muted');
    scale.append(element('span', dayName.format(days[0].day)), element('span', 'Högsta stapel ' + format.format(top)),
      element('span', 'Idag'));
    return [chart, scale];
  }

  function list(title, rows, render, empty) {
    const section = element('section', undefined, 'host-section');
    section.append(element('h3', title));
    if (!rows.length) {
      section.append(element('p', empty, 'muted'));
      return section;
    }
    const items = element('ol', undefined, 'host-list');
    const top = rows[0].count || 1;
    items.replaceChildren(...rows.map(row => {
      const item = element('li');
      const meter = element('progress');
      meter.value = row.count;
      meter.max = top;
      meter.setAttribute('aria-hidden', 'true');
      const [label, detail] = render(row);
      const name = element('span', undefined, 'host-label');
      name.append(label);
      if (detail) name.append(element('small', detail, 'network-name'));
      item.append(name, meter, element('span', format.format(row.count), 'num'));
      return item;
    }));
    section.append(items);
    return section;
  }

  const hostileText = row => [row.ips ? count(row.ips, 'IPS-larm', 'IPS-larm') : null,
    row.blocked ? format.format(row.blocked) + ' blockerade' : null].filter(Boolean).join(' · ');

  function render(data) {
    const local = data.role === 'local';
    get('host-title').textContent = data.name ?? data.ip;
    get('host-subtitle').textContent = (local ? 'Enhet hemma' : 'Extern adress') + (data.name ? ' · ' + data.ip : '');
    get('host-back').hidden = history.length === 0;

    const actions = get('host-actions');
    const copyButton = element('button', 'Kopiera adress', 'host-action');
    copyButton.type = 'button';
    copyButton.addEventListener('click', () => copy(data.ip));
    actions.replaceChildren(copyButton);
    if (!local && !data.demo) {
      actions.append(link('AbuseIPDB ↗', 'https://www.abuseipdb.com/check/' + encodeURIComponent(data.ip)),
        link('Shodan ↗', 'https://www.shodan.io/host/' + encodeURIComponent(data.ip)));
    }

    const place = [data.city, country(data.country)].filter(Boolean).join(', ');
    const facts = Object.entries({
      'Land': local ? null : place || 'Okänt',
      'Nätägare (ASN)': local ? null : data.network ?? 'Okänd',
      'Först sedd': data.first ? stamp.format(data.first) : null,
      'Senast sedd': data.last ? stamp.format(data.last) : null,
      'Händelser': format.format(data.count) + (data.flows ? ' (' + count(data.flows, 'trafikflöde', 'trafikflöden') + ')' : ''),
      'Datamängd': volume(data) && (local
        ? formatBytes(data.upload) + ' uppladdat · ' + formatBytes(data.download) + ' nedladdat'
        : formatBytes(data.upload) + ' skickat dit · ' + formatBytes(data.download) + ' hämtat därifrån'),
      'Riktning': data.count ? format.format(data.outbound) + ' utgående · ' + format.format(data.inbound) + ' inkommande' : null,
      'Blockerat': format.format(data.blocked),
      'IPS-larm': format.format(data.ips),
      'CrowdSec': data.crowdsec ? 'Spärrad' + ({ community: ' av gemenskapens lista', lists: ' via blocklista', manual: ' manuellt' }[data.crowdsec.group] ?? ' av din CrowdSec') +
        (data.crowdsec.scenario ? ' · ' + String(data.crowdsec.scenario).replace(/^crowdsecurity\//, '') : '') +
        (data.crowdsec.until ? ' · till ' + stamp.format(data.crowdsec.until) : '') : null,
    }).filter(([, value]) => value !== null);
    get('host-facts').replaceChildren(...facts.flatMap(([label, value]) => [element('dt', label), element('dd', value)]));

    get('host-chart').replaceChildren(...timeline(data.timeline));

    const sections = [];
    if (local) {
      sections.push(list('Länder', data.countries, row => [country(row.country) ?? row.country,
        row.blocked || row.ips ? hostileText(row) : null], 'Inga länder sparade.'));
      sections.push(list('Tjänster (portar)', data.ports, row => ['Port ' + row.port + (row.protocol ? '/' + row.protocol : ''),
        row.blocked || row.ips ? hostileText(row) : null], 'Inga portar sparade.'));
      sections.push(list('Externa adresser', data.partners, row => [hostButton(row.address),
        [row.network, country(row.country), volume(row)].filter(Boolean).join(' · ') || null], 'Ingen trafik sparad.'));
      sections.push(list('Blockerat mot enheten', data.attackers, row => [hostButton(row.address),
        [hostileText(row), country(row.country)].filter(Boolean).join(' · ')], 'Inget blockerat mot den här enheten.'));
    } else {
      sections.push(list('Enheter hemma som berörts', data.partners, row => [hostButton(row.address, row.name ?? row.address),
        [row.name ? row.address : null, hostileText(row) || null, volume(row)].filter(Boolean).join(' · ') || null],
        'Har inte nått någon enhet hemma.'));
      sections.push(list('Portar', data.ports, row => ['Port ' + row.port + (row.protocol ? '/' + row.protocol : ''),
        row.blocked || row.ips ? hostileText(row) : null], 'Inga portar sparade.'));
    }
    sections.push(list(local ? 'IPS-signaturer och regler mot enheten' : 'IPS-signaturer och regler', data.signatures,
      row => [row.label, (row.kind === 'ips' ? 'IPS' : 'Brandvägg') + ' · senast ' + stamp.format(row.last)],
      'Inga IPS-larm eller blockeringsregler.'));
    get('host-sections').replaceChildren(...sections);
    get('host-note').textContent = 'Visar de senaste ' + data.retentionDays + ' dagarna.' +
      ' Datamängd (↑ upp, ↓ ned) räknas från IPFIX-flöden.';
    get('host-body').hidden = false;
  }

  async function load(ip) {
    const token = ++request;
    current = ip;
    get('host-title').textContent = ip;
    get('host-subtitle').textContent = 'Hämtar…';
    get('host-back').hidden = history.length === 0;
    get('host-body').hidden = true;
    get('host-error').hidden = true;
    if (!dialog.open) dialog.showModal();
    try {
      const offset = -new Date().getTimezoneOffset();
      const response = await fetch('/api/host?ip=' + encodeURIComponent(ip) + '&tz=' + offset, {signal: AbortSignal.timeout(8000)});
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const data = await response.json();
      if (token === request) render(data);
    } catch {
      if (token !== request) return;
      get('host-subtitle').textContent = '';
      get('host-error').hidden = false;
    }
  }

  function open(ip) {
    if (!ip) return;
    if (dialog.open && current && current !== ip) history.push(current);
    else if (!dialog.open) history.length = 0;
    void load(ip);
  }

  document.addEventListener('click', event => {
    const target = event.target.closest?.('[data-host]');
    if (!target) return;
    event.preventDefault();
    open(target.dataset.host);
  });
  get('host-back').addEventListener('click', () => {
    const previous = history.pop();
    if (previous) void load(previous);
  });
  dialog.addEventListener('close', () => {
    history.length = 0;
    current = null;
    request++;
  });
  // A click on the dimmed backdrop closes the dialog, as on most phones.
  dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close();
  });
})();
