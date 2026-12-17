// "CrowdSec-spärrar": the decisions CrowdSec blocks right now, read from /api/crowdsec.
(() => {
  const get = id => document.getElementById(id);
  const format = new Intl.NumberFormat('sv-SE');
  const countries = new Intl.DisplayNames(['sv'], {type: 'region'});
  const stamp = new Intl.DateTimeFormat('sv-SE', {dateStyle: 'short', timeStyle: 'short'});
  const tabs = [...document.querySelectorAll('[data-crowdsec-tab]')];
  const origins = {
    local: 'CrowdSec hos dig',
    manual: 'Manuell (cscli)',
    community: 'Gemenskapen',
    lists: 'Blocklista',
  };
  // Plain Swedish for the scenarios a home server running Nginx Proxy Manager and SSH meets most.
  const scenarios = {
    'http-probing': 'Letar efter sidor som inte finns',
    'http-crawl-non_statics': 'Aggressiv genomsökning',
    'http-bad-user-agent': 'Känt attackverktyg',
    'http-cve': 'Försök att utnyttja känd sårbarhet',
    'http-sensitive-files': 'Letar efter känsliga filer',
    'http-path-traversal-probing': 'Försöker ta sig ut ur mappar',
    'http-sqli-probing': 'Försök till SQL-injektion',
    'http-xss-probing': 'Försök till XSS',
    'http-admin-interface-probing': 'Letar efter admin-sidor',
    'http-backdoors-attempts': 'Letar efter bakdörrar',
    'http-wordpress-scan': 'Söker efter WordPress',
    'http-wordpress_wpconfig': 'Försöker läsa WordPress-inställningar',
    'http-open-proxy': 'Försöker använda dig som proxy',
    'http-generic-bf': 'Lösenordsgissning på webbsida',
    'http-bf-wordpress_bf': 'Lösenordsgissning på WordPress',
    'ssh-bf': 'Lösenordsgissning på SSH',
    'ssh-slow-bf': 'Långsam lösenordsgissning på SSH',
    'ssh-cve-2024-6387': 'Försök mot SSH-sårbarhet',
    'nginx-req-limit-exceeded': 'För många förfrågningar',
    'netgear_rce': 'Försök mot Netgear-sårbarhet',
    'thinkphp-cve-2018-20062': 'Försök mot ThinkPHP-sårbarhet',
    'jira_cve-2021-26086': 'Försök mot Jira-sårbarhet',
    'fortinet-cve-2018-13379': 'Försök mot Fortinet-sårbarhet',
    'pulse-secure-sslvpn-cve-2019-11510': 'Försök mot VPN-sårbarhet',
    'f5-big-ip-cve-2020-5902': 'Försök mot F5-sårbarhet',
    'apache_log4j2_cve-2021-44228': 'Försök mot Log4j-sårbarhet',
    'grafana-cve-2021-43798': 'Försök mot Grafana-sårbarhet',
    'CVE-2017-9841': 'Försök mot PHPUnit-sårbarhet',
  };
  let tab = 'own';
  let data = null;

  function element(tag, value, className) {
    const item = document.createElement(tag);
    if (value !== undefined && value !== null) item.textContent = value;
    if (className) item.className = className;
    return item;
  }
  const country = code => {
    try {
      return code ? countries.of(code) : '—';
    } catch {
      return code;
    }
  };
  const shortScenario = name => String(name ?? '').replace(/^crowdsecurity\//, '');
  const scenarioText = name => {
    const short = shortScenario(name);
    if (/^lists:/.test(short)) return 'Blocklista ' + short.slice(6);
    return scenarios[short] ?? (short || 'Okänd orsak');
  };

  function left(until) {
    if (until === null || until === undefined) return 'Okänt';
    const minutes = Math.max(0, Math.round((until - Date.now()) / 60_000));
    if (minutes < 1) return 'nu';
    if (minutes < 60) return 'om ' + minutes + ' min';
    const hours = Math.floor(minutes / 60);
    if (hours < 48) return 'om ' + hours + ' h' + (minutes % 60 ? ' ' + (minutes % 60) + ' min' : '');
    const days = Math.floor(hours / 24);
    return 'om ' + days + ' d' + (hours % 24 ? ' ' + (hours % 24) + ' h' : '');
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
      title.title = row.label;
      item.append(title, meter, element('span', format.format(row.count)));
      return item;
    }));
  }

  function top(rows, pick) {
    const counts = new Map();
    for (const row of rows) {
      const label = pick(row);
      if (label) counts.set(label, (counts.get(label) ?? 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([label, count]) => ({ label, count }));
  }

  function row(decision) {
    const tr = element('tr');
    const ip = element('td');
    if (decision.ip) {
      // Opens the detail view (public/host.js).
      const link = element('button', decision.value, 'host-link');
      link.type = 'button';
      link.dataset.host = decision.ip;
      link.title = 'Visa detaljer';
      ip.append(link);
    } else {
      ip.append(element('span', decision.value));
      ip.append(element('small', decision.scope));
    }
    if (decision.type && decision.type !== 'ban') ip.append(element('small', decision.type));
    if (decision.simulated) ip.append(element('small', 'Simulerad, blockerar inte'));
    const reason = element('td');
    reason.append(element('span', scenarioText(decision.scenario)));
    const raw = shortScenario(decision.scenario);
    if (raw && scenarios[raw]) reason.append(element('small', raw));
    const origin = element('td', origins[decision.group] ?? decision.origin, 'crowdsec-origin ' + decision.group);
    const until = element('td', left(decision.until), 'num');
    if (decision.until) until.title = stamp.format(decision.until);
    const seen = element('td', null, 'num');
    if (decision.seen) {
      seen.append(element('span', format.format(decision.seen.count) + ' träffar'));
      const parts = [decision.seen.hostile ? format.format(decision.seen.hostile) + ' blockerade' : null,
        decision.seen.last ? 'senast ' + stamp.format(decision.seen.last) : null].filter(Boolean);
      if (parts.length) seen.append(element('small', parts.join(' · ')));
    } else {
      seen.textContent = '—';
    }
    tr.append(ip, element('td', country(decision.country)), reason, origin, until, seen);
    return tr;
  }

  function render() {
    if (!data) return;
    const message = get('crowdsec-message');
    const body = get('crowdsec-body');
    if (!data.enabled) {
      message.replaceChildren(
        element('strong', 'CrowdSec är inte påslaget. '),
        document.createTextNode(data.error ? 'Fel i inställningarna: ' + data.error :
          'Fyll i "CrowdSec-adress" och "CrowdSec API-nyckel" i Unraid-mallen för Ingress Atlas.'));
      message.hidden = false;
      body.hidden = true;
      return;
    }
    const failed = data.status.lastError;
    message.hidden = !failed;
    if (failed) {
      message.replaceChildren(element('strong', 'Kunde inte hämta från CrowdSec. '), document.createTextNode(failed));
    }
    body.hidden = !data.status.lastOk && !data.total;
    get('crowdsec-own-count').textContent = '(' + format.format(data.groups.local + data.groups.manual) + ')';
    get('crowdsec-match-count').textContent = '(' + format.format(data.matchCount) + ')';
    get('crowdsec-community-count').textContent = '(' + format.format(data.community.total) + ')';

    let rows;
    let empty;
    let scenarioRows;
    let countryRows;
    let foot;
    if (tab === 'own') {
      rows = data.own;
      empty = 'CrowdSec har inga egna spärrar just nu. De dyker upp här när CrowdSec stoppar någon som angriper dina tjänster.';
      scenarioRows = data.ownScenarios;
      countryRows = data.ownCountries;
      foot = data.ownTruncated ? 'Visar de ' + format.format(rows.length) + ' senaste.' : '';
    } else if (tab === 'matches') {
      rows = data.matches;
      empty = 'Ingen av de spärrade adresserna har synts i din trafik de senaste ' + data.retentionDays + ' dagarna.';
      scenarioRows = top(rows, item => item.scenario);
      countryRows = top(rows, item => item.country);
      foot = 'Spärrade adresser (egna och från gemenskapen) som också finns i Ingress Atlas trafikhistorik.' +
        (data.matchesTruncated ? ' Visar de ' + format.format(rows.length) + ' senast sedda.' : '');
    } else {
      rows = data.matches.filter(item => item.group === 'community' || item.group === 'lists');
      empty = 'Ingen adress från gemenskapens lista har synts i din trafik de senaste ' + data.retentionDays + ' dagarna.';
      scenarioRows = data.community.scenarios;
      countryRows = data.community.countries;
      foot = 'Gemenskapens lista har ' + format.format(data.community.total) + ' adresser som CrowdSec blockerar i förväg. ' +
        'Tabellen visar bara de som också har synts i din trafik; orsaker och länder gäller hela listan.';
    }
    get('crowdsec-rows').replaceChildren(...rows.map(row));
    get('crowdsec-empty').textContent = empty;
    get('crowdsec-empty').hidden = rows.length !== 0;
    get('crowdsec-scenarios-title').textContent = tab === 'community' ? 'Vanligaste orsaker i listan' : 'Vanligaste orsaker';
    renderList('crowdsec-scenarios', scenarioRows, scenarioText);
    renderList('crowdsec-countries', countryRows, country);
    get('crowdsec-foot').textContent = [foot, 'Gäller just nu, oavsett vald period. "Sedd här" räknar de senaste ' +
      data.retentionDays + ' dagarna.',
      data.status.lastOk ? 'Senast hämtat ' + stamp.format(data.status.lastOk) + '.' : '', data.demo ? 'Exempeldata i demoläget.' : ''].filter(Boolean).join(' ');
  }

  function select(target) {
    tab = target;
    for (const button of tabs) button.setAttribute('aria-pressed', String(button.dataset.crowdsecTab === tab));
    render();
  }

  async function refresh() {
    try {
      const response = await fetch('/api/crowdsec', {signal: AbortSignal.timeout(15000)});
      if (!response.ok) return;
      data = await response.json();
      render();
    } catch {
      // The overview already shows connection problems; keep the last list until the next poll.
    }
  }

  for (const button of tabs) button.addEventListener('click', () => select(button.dataset.crowdsecTab));
  setInterval(() => { if (!document.hidden) void refresh(); }, 30000);
  void refresh();
})();
