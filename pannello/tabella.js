// All devices in one table.
// v: the panel view { type: 'table', sort, desc, q, quiet }. Sort, search and the silent filter live in the view,
// so the redraw every 5 s keeps them. Handlers read the view when clicked, never when drawn.
const TABELLA_COLS = {
  nome: ['Nome', d => plain(label(d.ip))],
  tipo: ['Tipo', d => typeOf(d.ip) ? TYPES[typeOf(d.ip)] : 'Non indicato'],
  eventi: ['Eventi', d => d.evs.length],
  tentativi: ['Tentativi di accesso', d => d.logins],
  ultimo: ['Ultimo contatto', d => Date.parse(d.last) || 0],
};
const tabellaDesc = col => col !== 'nome' && col !== 'tipo';  // text goes A-Z first, numbers and times newest/biggest first
const tabellaState = v => { const col = TABELLA_COLS[v?.sort] ? v.sort : 'ultimo'; return { col, desc: typeof v?.desc === 'boolean' ? v.desc : tabellaDesc(col) }; };
const tabellaSet = change => go({ views: [...nav.views.slice(0, -1), { ...nav.views.at(-1), ...change }] }, true);
const tabellaQuiet = d => { const t = Date.parse(d.last); return !isNaN(t) && Date.now() - t > 30 * DAY; };
// One row per device, as on the Dispositivi page (this PC's tests follow its hide switch). evs is newest first.
function tabellaRows() {
  return [...byDevice(shown())].map(([ip, evs]) => ({
    ip, evs, last: evs[0].time, logins: evs.filter(e => e.level === 'alto').length,
    text: plain([label(ip), ip, noteMap[ip]].filter(Boolean).join(' ')),
  }));
}
// What the table shows, in order: the search, the silent filter, then the sort.
function tabellaList(v) {
  const st = tabellaState(v), all = tabellaRows(), q = plain(v?.q ?? '');
  const rows = all.filter(d => (!q || d.text.includes(q)) && !(v?.quiet && tabellaQuiet(d)));
  const key = TABELLA_COLS[st.col][1];
  rows.sort((a, b) => { const x = key(a), y = key(b), c = x < y ? -1 : x > y ? 1 : 0; return st.desc ? -c : c; });
  return { st, all, rows };
}
function tableView(v) {
  const { st, all, rows } = tabellaList(v), quietN = all.filter(tabellaQuiet).length;
  const head = el('tr', '', ...Object.entries(TABELLA_COLS).map(([k, [name]]) => {
    const on = k === st.col, th = el('th', '', keyed(button('btn text', () => { const cur = tabellaState(nav.views.at(-1)); tabellaSet({ sort: k, desc: cur.col === k ? !cur.desc : tabellaDesc(k) }); }, name + (on ? (st.desc ? ' ↓' : ' ↑') : '')), 'p-sort-' + k));
    th.scope = 'col';
    if (on) th.setAttribute('aria-sort', st.desc ? 'descending' : 'ascending');
    return th;
  }));
  const body = rows.map(d => {
    const name = el('th', '', d.ip ? keyed(button('term', () => openPanel({ type: 'device', ip: d.ip }, true), label(d.ip)), 'p-tab' + d.ip) : label(d.ip));
    name.scope = 'row';
    return el('tr', '', name, el('td', '', typeOf(d.ip) ? TYPES[typeOf(d.ip)] : 'Non indicato'), el('td', '', String(d.evs.length)), el('td', '', String(d.logins)), el('td', '', timeEl(d.last)));
  });
  // Scrollable on its own, so a narrow screen does not move the whole panel sideways.
  const box = el('div', 'tablebox', el('table', 'datatable', el('caption', '', 'Dispositivi: ' + count(rows.length, 'riga', 'righe') + (v?.q || v?.quiet ? ' (filtrati)' : '')), el('thead', '', head), el('tbody', '', ...body)));
  const old = document.querySelector('.tablebox'), left = old ? old.scrollLeft : 0;  // the panel is redrawn every 5 s
  box.tabIndex = 0; box.setAttribute('role', 'region'); box.setAttribute('aria-label', 'Tabella dei dispositivi, si scorre in orizzontale');
  keyed(box, 'p-tablebox'); queueMicrotask(() => { box.scrollLeft = left; });
  const q = v?.q ?? '';
  const chip = q ? keyed(button('chip', () => tabellaSet({ q: '' }), '«' + q.slice(0, 40) + '» ✕'), 'p-q') : null;
  if (chip) { chip.setAttribute('aria-pressed', 'true'); chip.setAttribute('aria-label', 'Togli la ricerca: ' + q); }
  const toggle = keyed(button('switch', () => tabellaSet({ quiet: !nav.views.at(-1).quiet }), 'Nascondi chi tace da 30 giorni', el('i')), 'p-quiet');
  toggle.setAttribute('role', 'switch'); toggle.setAttribute('aria-checked', String(!!v?.quiet));
  return [panelTitle('table', 'Tutti i dispositivi'),
    el('div', 'tools noprint', keyed(button('btn text', () => tabellaSearch(), 'Cerca un dispositivo'), 'p-search'), keyed(button('btn text', () => tabellaExport(), 'Esporta la tabella per Excel'), 'p-xls')),
    chip ? el('div', 'chips', chip) : null,
    !all.length ? emptyBox('shield', 'Nessun dispositivo', 'Quando un dispositivo tocca l’honeypot, compare qui.')
      : !rows.length ? emptyBox('search', 'Nessun dispositivo trovato', 'Prova con una parola più breve o togli la ricerca.') : box,
    el('p', 'note', quietN === 0 ? 'Nessun dispositivo tace da più di 30 giorni.' : quietN === 1 ? 'Un dispositivo tace da più di 30 giorni.' : quietN + ' dispositivi tacciono da più di 30 giorni.'),
    toggle];
}
function tabellaSearch() {
  const input = textInput(nav.views.at(-1).q ?? '', 'Per esempio: telefono, 192.168.1.20', 'Cerca un dispositivo', 60);
  form('Cerca un dispositivo', 'Cerca nel nome, nell’indirizzo e nella nota.', input, () => {
    tabellaSet({ q: clean(input.value).slice(0, 60) }); $('dialog').close();
  });
}
// CSV for Excel, like csvOf: BOM, ';', CRLF, every field quoted, formulas made text. No passwords here.
function tabellaCsv(rows) {
  const pad = n => String(n).padStart(2, '0');
  const safe = value => {
    const raw = value == null ? '' : String(value);
    const lead = raw.replace(/^ +/, '');
    let text = raw.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
    if (lead && '=+-@\t\r\n'.includes(lead[0])) text = "'" + text;
    return '"' + text.replaceAll('"', '""') + '"';
  };
  const last = t => { const d = new Date(t); return isNaN(d) ? '' : dayKey(t) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
  const lines = rows.map(d => [label(d.ip), d.ip, typeOf(d.ip) ? TYPES[typeOf(d.ip)] : 'Non indicato', d.evs.length, d.logins, last(d.last)].map(safe).join(';'));
  return '\uFEFF' + [['Dispositivo', 'Indirizzo', 'Tipo', 'Eventi', 'Tentativi di accesso', 'Ultimo contatto'].map(safe).join(';'), ...lines].map(line => line + '\r\n').join('');
}
function tabellaExport() {
  const { rows } = tabellaList(nav.views.at(-1));
  if (!rows.length) return snack('Non ci sono dispositivi da esportare');
  saveFile('honeypot-dispositivi-' + dayKey(new Date().toISOString()) + '.csv', 'text/csv;charset=utf-8', tabellaCsv(rows));
  snack(count(rows.length, 'dispositivo esportato', 'dispositivi esportati'), 5000);
}
