// "Automatisk spärr i UniFi": switches for blocking attackers and their countries, through /api/autoblock.
(() => {
  const get = id => document.getElementById(id);
  const format = new Intl.NumberFormat('sv-SE');
  const countries = new Intl.DisplayNames(['sv'], {type: 'region'});
  const stamp = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'short', timeStyle: 'short'});
  const switches = {attackers: get('autoblock-attackers'), countries: get('autoblock-countries')};
  let busy = false;
  // Counts answers from changes, so a poll that started before a change cannot overwrite it.
  let generation = 0;
  let allowEdited = false;

  function element(tag, value, className) {
    const item = document.createElement(tag);
    if (value !== undefined && value !== null) item.textContent = value;
    if (className) item.className = className;
    return item;
  }
  const country = code => {
    try {
      return countries.of(code);
    } catch {
      return code;
    }
  };
  const names = rows => rows.map(row => country(row.country ?? row)).join(', ');
  const plural = (count, one, many) => format.format(count) + ' ' + (count === 1 ? one : many);

  function message(text) {
    get('autoblock-message').textContent = text ?? '';
    get('autoblock-message').hidden = !text;
  }

  function render(data) {
    const {status, active, settings, rules} = data;
    const on = active.attackers || active.countries;
    get('autoblock-state').textContent = data.demo ? 'Exempel i demoläget' : status.lastError && (on || status.applied) ? 'Problem, se nedan' :
      on ? 'På' + (status.lastOk ? ' · senast uppdaterad ' + stamp.format(status.lastOk) : ' · första uppdateringen kommer strax') : 'Av';
    message(!data.available && !data.demo ? 'Fyll i "UniFi API-nyckel" (UNIFI_API_KEY) i Unraid för att kunna slå på spärren.' :
      data.locked ? 'Spärren är låst i avstängt läge. ' + (status.lastError ?? 'Ta bort AUTOBLOCK=0 i Unraid för att styra den här.') :
        status.lastError ? 'Kunde inte uppdatera UniFi: ' + status.lastError + (on || !status.applied ? '' : ' Reglerna kan ligga kvar. Nytt försök var femte minut.') :
          status.paused ? 'Minst en av reglerna är pausad i UniFi och spärrar inte. Slå av och på här för att starta den igen.' : status.warning);
    const usable = data.available && !data.locked;
    for (const [key, input] of Object.entries(switches)) {
      input.checked = settings[key] && !data.locked;
      input.disabled = busy || !(usable || (data.available && settings[key]));
    }
    get('autoblock-attackers-note').textContent = (active.attackers ? 'Spärras nu: ' : 'Skulle spärras nu: ') +
      plural(data.attackers.length, 'adress', 'adresser') + ' med minst ' + format.format(rules.minHits) + ' angrepp på ' + rules.days + ' dagar';
    get('autoblock-countries-note').textContent = (active.countries ? 'Spärras nu: ' : 'Skulle spärras nu: ') +
      (data.countries.length ? names(data.countries) : 'inga länder') + '. Gäller länder med minst ' + rules.countryMin + ' angripande adresser.' +
      (data.spared.length ? ' Undantas: ' + names(data.spared) + '.' : '');
    if (!allowEdited) get('autoblock-allow').value = settings.allow.join(', ');
    get('autoblock-allow').disabled = get('autoblock-save').disabled = busy || data.demo;
    get('autoblock-allow-names').textContent = names(settings.allow);
    get('autoblock-summary').textContent = 'Visa adresserna (' + format.format(data.attackers.length) + ')';
    get('autoblock-rows').replaceChildren(...data.attackers.map(row => {
      const tr = element('tr');
      const ip = element('td');
      // Opens the detail view (public/host.js).
      const link = element('button', row.address, 'host-link');
      link.type = 'button';
      link.dataset.host = row.address;
      ip.append(link);
      tr.append(ip, element('td', country(row.country)), element('td', format.format(row.count)),
        element('td', format.format(row.ips)), element('td', stamp.format(row.last)));
      return tr;
    }));
  }

  async function refresh() {
    if (busy) return;
    const started = generation;
    try {
      const response = await fetch('/api/autoblock', {signal: AbortSignal.timeout(15000)});
      if (!response.ok) return;
      const data = await response.json();
      if (!busy && started === generation) render(data);
    } catch {
      // The overview already shows connection problems.
    }
  }

  async function change(value) {
    busy = true;
    generation++;
    for (const input of [...Object.values(switches), get('autoblock-allow'), get('autoblock-save')]) input.disabled = true;
    get('autoblock-state').textContent = 'Uppdaterar UniFi…';
    let failure = null;
    try {
      const response = await fetch('/api/autoblock', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(value),
      });
      const data = await response.json();
      busy = false;
      if (response.ok) {
        if (value.allow !== undefined) allowEdited = false;
        render(data);
        return;
      }
      failure = data.error;
    } catch {
      failure = 'Fick inget svar från Ingress Atlas.';
    }
    busy = false;
    await refresh();
    message(failure);
  }

  for (const [key, input] of Object.entries(switches)) input.addEventListener('change', () => void change({[key]: input.checked}));
  get('autoblock-allow').addEventListener('input', () => { allowEdited = true; });
  get('autoblock-allow-form').addEventListener('submit', event => {
    event.preventDefault();
    void change({allow: get('autoblock-allow').value.split(/[\s,;]+/).filter(Boolean)});
  });
  setInterval(() => { if (!document.hidden) void refresh(); }, 30000);
  void refresh();
})();
