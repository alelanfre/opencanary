// Report of one period, to read, copy or save, and export of one device.
// Other devices only: this PC's own tests are left out (the callers filter them).
const RAPPORTO_PERIODS = [[7, 'Ultimi 7 giorni'], [30, 'Ultimi 30 giorni'], [0, 'Tutto il registro']];
const RAPPORTO_DAY = 24 * 3600 * 1000;
const rapportoDaysOf = view => RAPPORTO_PERIODS.some(([d]) => d === view?.days) ? view.days : 7;
const rapportoName = ip => { const name = clean(label(ip)).slice(0, 60); return name.includes(clean(ip)) ? name : name + ' (' + clean(ip) + ')'; };
const rapportoWord = (n, prev) => n > prev ? 'più di prima' : n < prev ? 'meno di prima' : 'come prima';
// Events of the period; days 0 means all of them.
const rapportoEvents = (events, days, now) => events.filter(e => !days || Date.parse(e.time) >= now - days * RAPPORTO_DAY);

// Plain numbers of one period. events: the other devices' events; now: milliseconds.
function rapportoData(events, days, now) {
  const cur = rapportoEvents(events, days, now);
  const old = days ? events.filter(e => Date.parse(e.time) >= now - 2 * days * RAPPORTO_DAY && Date.parse(e.time) < now - days * RAPPORTO_DAY) : [];
  const tries = evs => evs.filter(e => e.level === 'alto');
  const sources = cur.map(e => e.source).filter(Boolean);
  return {
    days, total: cur.length, prevTotal: old.length, attempts: tries(cur).length, prevAttempts: tries(old).length,
    devices: new Set(sources).size, topDevices: tally(sources),
    topServices: tally(cur.map(e => e.service).filter(Boolean)),
    attemptDays: tally(tries(cur).map(e => dayKey(e.time)).filter(Boolean)).sort((a, b) => a[0] < b[0] ? 1 : -1),
  };
}
// The report as lines of plain text: for copy and for the saved file. Passwords are never read here.
function rapportoLines(r) {
  const cmp = (n, prev) => r.days ? ' (periodo precedente: ' + prev + ', ' + rapportoWord(n, prev) + ')' : '';
  const list = (rows, text) => rows.length ? rows.slice(0, 10).map(([v, n]) => '  ' + text(v) + ': ' + n) : ['  Nessuno'];
  return ['Rapporto honeypot: ' + (RAPPORTO_PERIODS.find(([d]) => d === r.days) ?? RAPPORTO_PERIODS[0])[1],
    'Questo PC non è incluso: contano solo gli altri dispositivi.', '',
    'Eventi: ' + r.total + cmp(r.total, r.prevTotal),
    'Dispositivi: ' + r.devices,
    'Tentativi di accesso: ' + r.attempts + cmp(r.attempts, r.prevAttempts),
    'Giorni con tentativi di accesso: ' + r.attemptDays.length, '',
    'Dispositivi più attivi:', ...list(r.topDevices, rapportoName), '',
    'Servizi più toccati:', ...list(r.topServices, s => clean(s).slice(0, 60)), '',
    'Giorni con tentativi di accesso:', ...list(r.attemptDays, longDay)];
}
// Read at click time: the panel may have been redrawn since the button was made.
const rapportoCurrent = () => rapportoData(data.events.filter(e => !mine(e)), rapportoDaysOf(nav.views.at(-1)), Date.now());
function rapportoSaveText() {
  saveFile('rapporto-honeypot-' + dayKey(Date.now()) + '.txt', 'text/plain;charset=utf-8', '\uFEFF' + rapportoLines(rapportoCurrent()).join('\r\n') + '\r\n');
  snack('Rapporto salvato, senza password', 5000);
}
function rapportoSaveJson() {
  const rows = rapportoEvents(data.events.filter(e => !mine(e)), rapportoDaysOf(nav.views.at(-1)), Date.now()).map(e => ({
    time: e.time ?? null, source: e.source ?? null, name: label(e.source), service: e.service ?? null, level: e.level ?? null, what: e.what ?? null,
    user: e.user ?? null, device: e.device ?? null, client: e.client ?? null, port: e.port ?? null, passwordTried: e.password != null,
  }));
  if (!rows.length) return snack('Non ci sono eventi da salvare');
  saveFile('rapporto-honeypot-dati-' + dayKey(Date.now()) + '.json', 'application/json;charset=utf-8', JSON.stringify(rows, null, 2));
  snack(count(rows.length, 'evento salvato', 'eventi salvati') + ', password non incluse', 5000);
}
function reportView(v) {
  const days = rapportoDaysOf(v), r = rapportoData(data.events.filter(e => !mine(e)), days, Date.now());
  const stat = (n, text) => el('div', 'stat', el('b', '', String(n)), el('span', '', text));
  const seg = el('div', 'seg', ...RAPPORTO_PERIODS.map(([d, text]) => {
    const b = keyed(button('', () => go({ views: [...nav.views.slice(0, -1), { ...nav.views.at(-1), days: d }] }, true), text), 'p-rep' + d);
    b.setAttribute('aria-pressed', d === days);
    return b;
  }));
  seg.setAttribute('role', 'group'); seg.setAttribute('aria-label', 'Periodo del rapporto');
  const list = (rows, text) => rows.length ? topList(rows, text) : el('p', 'tech', 'Nessuno nel periodo.');
  return [panelTitle('file', 'Rapporto'),
    el('p', 'note', 'Le prove fatte da questo PC non sono contate.'),
    seg,
    el('div', 'stats', stat(r.total, r.total === 1 ? 'evento' : 'eventi'), stat(r.devices, r.devices === 1 ? 'dispositivo' : 'dispositivi'),
      stat(r.attempts, r.attempts === 1 ? 'tentativo di accesso' : 'tentativi di accesso')),
    days ? el('p', 'tech', 'Periodo precedente: eventi ' + r.prevTotal + ', ' + rapportoWord(r.total, r.prevTotal) + '; tentativi di accesso ' + r.prevAttempts + ', ' + rapportoWord(r.attempts, r.prevAttempts) + '.')
      : el('p', 'tech', 'Per tutto il registro non c’è un periodo precedente da confrontare.'),
    el('h3', '', 'Dispositivi più attivi'), list(r.topDevices, rapportoName),
    el('h3', '', 'Servizi più toccati'), list(r.topServices, s => clean(s).slice(0, 60)),
    el('h3', '', 'Giorni con tentativi di accesso'), list(r.attemptDays, longDay),
    el('div', 'pactions', act('copytext', 'Copia il testo', () => copy(rapportoLines(rapportoCurrent()).join('\n'), 'Rapporto copiato, senza password')),
      act('savetxt', 'Salva come file di testo', rapportoSaveText), act('savejson', 'Salva i dati (JSON)', rapportoSaveJson))];
}
// One device's events as a spreadsheet file. Passwords are not included.
function exportDevice(ip) {
  const evs = ofDevice(ip);
  if (!evs.length) return snack('Non ci sono eventi da esportare');
  saveFile('honeypot-' + String(ip ?? 'sconosciuto').replace(/[^\w.-]/g, '_') + '-' + dayKey(Date.now()) + '.csv', 'text/csv;charset=utf-8', csvOf(evs, label, false));
  snack(count(evs.length, 'evento esportato', 'eventi esportati') + ', password non incluse', 5000);
}
