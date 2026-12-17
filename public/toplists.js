// "Värsta angripare": hostile addresses, countries and ports for the selected period, with copy buttons for blocklists.
(() => {
  const get = id => document.getElementById(id);
  const periodButtons = [...document.querySelectorAll('[data-period]')];
  const format = new Intl.NumberFormat('sv-SE');
  const countries = new Intl.DisplayNames(['sv'], {type: 'region'});
  const stamp = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'short', timeStyle: 'short'});
  const labels = { '15m': '15 min', '1h': '1 timme', '24h': '24 timmar', '7d': '7 dagar', '14d': '14 dagar', '30d': '30 dagar' };
  let shown = '';
  let statusTimer;

  const currentPeriod = () => periodButtons.find(button => button.getAttribute('aria-pressed') === 'true')?.dataset.period ?? '15m';
  const country = code => {
    try {
      return code ? countries.of(code) : '—';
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

  function say(text) {
    const status = get('copy-status');
    status.textContent = text;
    clearTimeout(statusTimer);
    statusTimer = setTimeout(() => { status.textContent = ''; }, 4000);
  }

  // The panel is usually opened over plain http on the LAN, where navigator.clipboard is missing.
  async function copy(text, done) {
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error('no clipboard');
      await navigator.clipboard.writeText(text);
    } catch {
      const area = element('textarea', text);
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.append(area);
      area.select();
      const ok = document.execCommand('copy');
      area.remove();
      if (!ok) {
        say('Kunde inte kopiera. Markera och kopiera för hand: ' + text.slice(0, 200));
        return;
      }
    }
    say(done);
  }

  async function copyBlocklist(separator) {
    const period = currentPeriod();
    try {
      const response = await fetch('/api/blocklist.txt?period=' + period, {signal: AbortSignal.timeout(8000)});
      if (!response.ok) throw new Error(String(response.status));
      const list = (await response.text()).split('\n').filter(Boolean);
      if (!list.length) return say('Inga adresser att kopiera för ' + labels[period] + '.');
      await copy(list.join(separator), format.format(list.length) + ' adresser kopierade (' + labels[period] + ').');
    } catch {
      say('Kunde inte hämta blocklistan.');
    }
  }

  function renderList(id, rows, name) {
    const list = get(id);
    if (!rows.length) {
      list.replaceChildren(element('li', 'Inga uppgifter', 'muted'));
      return;
    }
    list.replaceChildren(...rows.map(row => {
      const item = element('li');
      const meter = element('progress');
      meter.value = row.count;
      meter.max = rows[0].count;
      meter.setAttribute('aria-hidden', 'true');
      const title = element('span', name(row.label));
      title.title = title.textContent + ' · ' + format.format(row.addresses) + ' adresser';
      title.append(element('small', format.format(row.addresses) + (row.addresses === 1 ? ' adress' : ' adresser'), 'network-name'));
      item.append(title, meter, element('span', format.format(row.count)));
      return item;
    }));
  }

  function renderAttackers(rows) {
    get('no-attackers').hidden = rows.length !== 0;
    get('attackers').replaceChildren(...rows.map(row => {
      const tr = element('tr');
      const ip = element('td');
      // Opens the detail view (public/host.js), which also links to AbuseIPDB and Shodan.
      const link = element('button', row.address, 'host-link');
      link.type = 'button';
      link.dataset.host = row.address;
      link.title = 'Visa detaljer';
      const button = element('button', 'Kopiera', 'copy-ip');
      button.type = 'button';
      button.setAttribute('aria-label', 'Kopiera ' + row.address);
      button.addEventListener('click', () => copy(row.address, row.address + ' kopierad.'));
      ip.append(link, button);
      if (row.crowdsec) {
        const badge = element('span', 'CrowdSec', 'crowdsec-badge');
        badge.title = 'Spärrad av CrowdSec' + (row.crowdsec.group === 'community' ? ' (gemenskapens lista)' : '') +
          (row.crowdsec.scenario ? ': ' + row.crowdsec.scenario : '');
        ip.append(badge);
      }
      if (row.network) ip.append(element('small', row.network));
      if (row.signature) ip.append(element('small', row.signature));
      tr.append(ip, element('td', country(row.country)), element('td', format.format(row.count), 'num'),
        element('td', format.format(row.ips), 'num'), element('td', format.format(row.ports), 'num'),
        element('td', stamp.format(row.last), 'num'));
      return tr;
    }));
  }

  async function refresh() {
    const period = currentPeriod();
    try {
      const response = await fetch('/api/toplists?period=' + period, {signal: AbortSignal.timeout(8000)});
      if (!response.ok) return;
      const data = await response.json();
      if (data.period !== currentPeriod()) return;
      const signature = JSON.stringify(data);
      if (signature === shown) return;
      shown = signature;
      get('threats-note').textContent = 'IPS-larm och blockerad trafik under ' + labels[period];
      get('download-blocklist').href = '/api/blocklist.txt?period=' + period;
      renderAttackers(data.attackers);
      renderList('threat-countries', data.countries, country);
      renderList('threat-ports', data.ports, port => 'Port ' + port);
    } catch {
      // The overview already shows connection problems; keep the last lists until the next poll.
    }
  }

  get('copy-blocklist').addEventListener('click', () => copyBlocklist('\n'));
  get('copy-blocklist-comma').addEventListener('click', () => copyBlocklist(','));
  // app.js owns the period buttons; follow their pressed state instead of sharing code with it.
  new MutationObserver(() => void refresh()).observe(document.querySelector('.heading nav'), {
    subtree: true, attributes: true, attributeFilter: ['aria-pressed'],
  });
  setInterval(() => { if (!document.hidden) void refresh(); }, 15000);
  void refresh();
})();
