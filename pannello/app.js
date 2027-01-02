// Names, passwords and programs are chosen by whoever attacks the honeypot:
// they are only ever written as text, never as HTML.
const $ = id => document.getElementById(id);
const quote = s => "'" + s.replaceAll("'", "''") + "'";
const authorize = r => '& ' + quote(r.adb) + ' -s ' + quote(r.serial) + ' shell -t "sudo usermod -aG canary arduino && sudo systemctl restart --no-block adbd"';
const ICONS = {
  shield: 'M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6zM8.500 12l2.500 2.500 4.500-5',
  alert: 'M12 3l10 18H2zM12 10v5M12 18v.01',
  usb: 'M12 3v18M12 3l-3 3M12 3l3 3M12 17l-5-3v-3M12 14l5-3V8',
  key: 'M14.500 9.500a4 4 0 1 0-4 4c.8 0 1.500-.2 2.200-.6L15 15h2v2h2v2h2v-3l-6.900-5c.3-.5.4-1 .4-1.500zM9 9v.01',
  web: 'M3 5h18v14H3zM3 9h18',
  door: 'M5 21h14M7 21V4h10v17M13.500 12v.01',
  network: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
  pc: 'M3 5h18v11H3zM8 20h8M12 16v4',
  unknown: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9.500 9.500a2.500 2.500 0 1 1 3.500 2.300c-.7.3-1 .8-1 1.700M12 16.500v.01',
  down: 'M6 9l6 6 6-6',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  eyeoff: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM4 4l16 16',
  bell: 'M6 10a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7zM10 20.500h4',
  terminal: 'M3 5h18v14H3zM7 9.500l3 2.500-3 2.500M12.500 15H17',
  remote: 'M3 4h18v12H3zM8 20h8M12 16v4M9.500 7.500L7 10l2.500 2.500M14.500 7.500L17 10l-2.500 2.500',
  folder: 'M3 6h6l2 2h10v11H3z',
  upload: 'M12 16V4M7.500 8.500L12 4l4.500 4.500M4 20h16',
  window: 'M4 4h16v16H4zM12 4v16M4 12h16',
  phone: 'M7 3h10v18H7zM12 18v.01',
  tv: 'M3 7h18v11H3zM8 3l4 4 4-4M8 21h8',
  printer: 'M7 9V4h10v5M7 17H4V9h16v8h-3M7 14h10v6H7z',
  routerbox: 'M4 13h16v6H4zM8 16v.01M12 16v.01M12 13V9.500M8 7a5.500 5.500 0 0 1 8 0',
  left: 'M15 5l-7 7 7 7',
  right: 'M9 5l7 7-7 7',
  back: 'M20 12H5M11 6l-6 6 6 6',
  check: 'M5 13l4 4L19 7',
  gear: 'M4 7h10M18 7h2M4 17h2M10 17h10M16 4.500v5M8 14.500v5',
  chart: 'M4 20h16M7 20v-7M12 20V5M17 20v-10',
  list: 'M9 6h11M9 12h11M9 18h11M4.500 6v.01M4.500 12v.01M4.500 18v.01',
  search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM16 16l5 5',
  up: 'M12 19V5M6 11l6-6 6 6',
  close: 'M6 6l12 12M18 6L6 18',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  pin: 'M9 3h6l-1 7 4 4H6l4-4zM12 14v7',
  table: 'M3 5h18v14H3zM3 10h18M3 14.500h18M9 5v14',
  file: 'M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6',
  belloff: 'M6 10a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7zM10 20.500h4M4 3l16 18',
};
const FAV = { good: '#2e7d32', warn: '#f9a825', bad: '#c62828', off: '#9e9e9e' };
const TAG = { alto: 'Tentativo di accesso', medio: 'Controllo delle porte', basso: 'Visita' };
const ROUTER_NOTE = 'Il router controlla spesso i dispositivi collegati alla rete: se non prova ad accedere, di solito è normale.';
const TYPE_ICONS = { telefono: 'phone', tv: 'tv', pc: 'pc', stampante: 'printer', router: 'routerbox', altro: 'unknown' };
const DAY = 24 * 3600 * 1000;
const store = { get: (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }, set: (k, v) => localStorage.setItem(k, JSON.stringify(v)) };
const TABS = { devices: ['pc', 'Dispositivi'], history: ['list', 'Cronologia'], summary: ['chart', 'Riepilogo'] };
// Filters of the history. ip: '' everyone, 'altri' everyone but this PC, or one address.
const NO_FILTER = { q: '', period: '', ip: '', level: '', service: '', day: '', dow: null, hour: null };
const COVER_MS = 5 * 60 * 1000;
let data = null, limit = 100, showPw = false;
// Where the user is. It lives in the browser history: reload keeps it and Back undoes it.
let nav = { tab: 'devices', f: NO_FILTER, views: [], depth: 0 };
let seen = store.get('seen2', ''), names = store.get('names', {}), notify = store.get('notify', false), notified = null;
let knownMap = store.get('known', {}), seenBy = store.get('seenBy', {}), hideMine = store.get('hideMine', false);
let noteMap = store.get('notes', {}), typeMap = store.get('types', {}), stepMap = store.get('steps', {}), myNames = store.get('mynames', []);
let panelUp = false, opener = null, reveal = null, near = null;  // reveal: the one view whose passwords are shown
let lastCopy = null;  // the open event, in case it leaves the log
const wide = matchMedia('(min-width: 1100px)');  // from here on the panel sits beside the page
const lastVisit = store.get('visit', null);  // newest event seen in the previous visit
const open = new Set(), openGroups = new Set();
let justOpened = null, arrived = new Set();  // what to animate once at the next render
let favLevel = '';
let pinMap = store.get('pins', {}), missedClosed = false, build0 = null;  // build0: the first build seen in this page
const tabScroll = {};  // scroll position of each section, kept while the page is open

function el(tag, cls, ...kids) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...kids.filter(k => k != null));
  return e;
}
function icon(name) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), p = document.createElementNS(s.namespaceURI, 'path');
  s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('aria-hidden', 'true');
  p.setAttribute('d', ICONS[name]); s.append(p);
  return s;
}
function button(cls, onclick, ...kids) {
  const b = el('button', 'tap ' + cls, ...kids);
  b.type = 'button'; b.onclick = onclick;
  return b;
}
const keyed = (b, k) => { b.dataset.key = k; return b; };
const count = (n, one, many) => n + ' ' + (n === 1 ? one : many);
const clock = t => new Date(t).toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit' });
function day(t) {
  const d = new Date(t), now = new Date(), yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (d.toDateString() === now.toDateString()) return 'Oggi';
  if (d.toDateString() === yesterday.toDateString()) return 'Ieri';
  return isNaN(d) ? 'Data sconosciuta' : d.toLocaleDateString('it-IT', { day: 'numeric', month: 'long', year: 'numeric' });
}
const when = t => isNaN(Date.parse(t)) && typeof t !== 'number' ? 'in data sconosciuta' : day(t) === 'Oggi' ? 'oggi alle ' + clock(t) : day(t) === 'Ieri' ? 'ieri alle ' + clock(t) : 'il ' + day(t) + ' alle ' + clock(t);
const exact = t => isNaN(Date.parse(t)) ? 'ora sconosciuta' : new Date(t).toLocaleString('it-IT', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
function ago(t, short) {
  const m = Math.floor((Date.now() - Date.parse(t)) / 60000);
  if (isNaN(m)) return 'ora sconosciuta';
  if (m < 1 && m >= -1) return 'adesso';
  if (m > 0 && m < 60) return count(m, 'minuto', 'minuti') + ' fa';
  if (m > 0 && m < 720) return count(Math.floor(m / 60), 'ora', 'ore') + ' fa';
  return short ? clock(t) : day(t) + ' ' + clock(t);
}
function timeEl(t, short) {
  const e = el('time', '', ago(t, short));
  e.dateTime = t; e.title = exact(t); e.dataset.t = t;
  if (short) e.dataset.short = '1';
  return e;
}
const refreshTimes = () => document.querySelectorAll('time[data-t]').forEach(e => { e.textContent = ago(e.dataset.t, !!e.dataset.short); });
const mine = e => !!e.source && e.source === data.pc;
const label = ip => Object.hasOwn(names, ip) ? names[ip] : ip && ip === data.pc ? 'Questo PC' : ip && ip === data.router ? 'Router' : ip ? 'Dispositivo ' + ip : 'Indirizzo sconosciuto';
const source = ip => ip && Object.hasOwn(data.sources ?? {}, ip) && data.sources[ip] || {};
const known = ip => !!ip && Object.hasOwn(knownMap, ip) && !!knownMap[ip];
const seenOf = ip => Object.hasOwn(seenBy, ip) && seenBy[ip] > seen ? seenBy[ip] : seen;
const fresh = e => !mine(e) && e.time > seenOf(e.source);
const service = name => Object.hasOwn(SERVICES, name) ? SERVICES[name] : OTHER_SERVICE;
const glyph = e => service(e.service).icon;
const typeOf = ip => ip && Object.hasOwn(typeMap, ip) ? typeMap[ip] : ip && ip === data.pc ? 'pc' : ip && ip === data.router ? 'router' : null;
const typeIcon = ip => TYPE_ICONS[typeOf(ip)] ?? 'unknown';
// Control and text-direction characters: pasted in a terminal, a line break would run a command.
const clean = s => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, ' ').trim();
const plainName = s => clean(s).toLowerCase().replace(/^.*\\/, '').replace(/@.*$/, '');  // without domain
const usesMyName = e => !!e.user && !mine(e) && myNames.some(n => plainName(n) === plainName(e.user));
const suggested = ip => { const e = data.events.find(e => e.source === ip && e.device && clean(e.device)); return e ? clean(e.device).slice(0, 40) : null; };
const shown = () => data.events.filter(e => !(hideMine && mine(e)));
const byDevice = evs => { const m = new Map(); for (const e of evs) m.has(e.source) ? m.get(e.source).push(e) : m.set(e.source, [e]); return m; };
// Severity of one device's new events: red, yellow or calm.
const tone = evs => !evs.length ? 'calm' : evs.some(e => e.level === 'alto') ? 'red' : known(evs[0].source) ? 'calm' : 'yellow';
const rankOf = es => { const t = tone(es.filter(fresh)); return t === 'red' ? 0 : t === 'yellow' ? 1 : es.some(e => e.level === 'alto') ? 2 : 3; };
// Rows with the same group become one row, at the place of the newest event.
function grouped(evs) {
  const rows = [], byGroup = new Map();
  for (const e of evs) {
    if (e.group && byGroup.has(e.group)) { byGroup.get(e.group).push(e); continue; }
    const row = [e];
    rows.push(row);
    if (e.group) byGroup.set(e.group, row);
  }
  return rows;
}
function during(row) {
  const s = Math.abs(Date.parse(row[0].time) - Date.parse(row[row.length - 1].time)) / 1000;
  if (!(s >= 60)) return 'in pochi secondi';
  const m = Math.round(s / 60);
  return 'in ' + (m === 1 ? '1 minuto' : m + ' minuti');
}

function snack(text, ms = 3000, undo) {
  // A modal panel covers the page and blocks it: the message has to be inside.
  ($('panel').matches(':modal') ? $('panel') : document.body).append($('snack'));
  const hide = () => $('snack').classList.remove('on'), x = button('x', hide, icon('close'));
  x.setAttribute('aria-label', 'Chiudi il messaggio');
  $('snack').replaceChildren(icon('check'), el('span', 'msg', text), ...(undo ? [button('text', () => { undo(); hide(); render(); }, 'Annulla')] : []), x);
  $('snack').classList.add('on');
  clearTimeout(snack.t); snack.t = setTimeout(hide, ms);
}
const undoable = (text, undo) => snack(text, 8000, undo);
function show(...kids) {
  $('dialog').replaceChildren(...kids);
  if (!$('dialog').open) $('dialog').showModal();
}
// A click on the backdrop, not on the padding of the window.
function outside(e) {
  const r = e.currentTarget.getBoundingClientRect();
  return e.target === e.currentTarget && (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom);
}
$('dialog').onclick = e => { if (outside(e)) $('dialog').close(); };

const ADVICE = {
  alto: 'Ha cercato di entrare indovinando nome utente o password. È il segnale più serio: nessuno ha motivo di farlo su questo indirizzo.',
  medio: 'Ha verificato se questa porta era aperta. Può essere l’inizio di un attacco, ma anche un programma che cerca cartelle condivise o dispositivi in rete.',
  basso: 'Ha aperto la finta schermata di Windows nel browser, senza provare ad accedere. Può essere semplice curiosità.',
};
const ADVICE_SHARE = 'Un computer ha provato a entrare nella finta condivisione file. Windows può inviare da solo il nome di chi lo usa appena si apre questo indirizzo, quindi controlla prima se è un dispositivo di casa. La password non è leggibile.';
const ADVICE_RDP = 'Qualcuno ha inserito un nome utente e una password per entrare in Desktop remoto. La password viaggia protetta e non è leggibile.';
const ADVICE_SCAN = 'Ha controllato quali porte di questo PC rispondono. Se non riconosci il dispositivo, scopri di chi è.';
const ADVICE_KEY = 'Ha provato a entrare in SSH con una chiave, senza password. Se non riconosci il dispositivo, è un segnale serio: nessuno ha motivo di farlo su questo indirizzo.';
const ADVICE_SMB1 = 'Ha cercato una vecchia versione della condivisione file di Windows, piena di falle note. Di solito lo fanno i programmi che cercano PC da attaccare. Non ha provato ad entrare.';
const ADVICE_SHARE_MEDIO = 'Si è collegato alla condivisione file senza entrare, oppure ha fatto richieste insolite. Di solito è un dispositivo che cerca cartelle condivise, o un programma che controlla la rete.';
// Services whose level alone would say something false (see testi.js for what each one is).
const ADVICE_SERVICE = {
  'Porta 135': 'Ha contattato i servizi di Windows, senza provare ad accedere. Può essere un programma che controlla la rete.',
  'Porta 139': 'Ha bussato alla porta della vecchia condivisione file di Windows. Senza tentativi di accesso, di solito sta solo controllando.',
  'Nome in rete': 'Ha chiesto sulla rete il nome di questo PC. È una richiesta normale di Windows: preoccupa solo se non riconosci il dispositivo.',
  'Porta 7680': 'Ha bussato alla porta 7680, senza provare ad accedere. Di solito è un programma che controlla se il PC è acceso.',
};
// The detail label: SMB can name a Windows version where a tool would go.
const toolLabel = tool => tool && /^Windows /.test(tool) ? 'Versione dichiarata' : 'Strumento riconosciuto';
// The advice for one event, most specific first.
function adviceOf(e) {
  const what = String(e.what ?? '');
  if (e.service === 'Condivisione file' && e.level === 'alto') return ADVICE_SHARE;
  if (e.service === 'Desktop remoto' && e.level === 'alto') return ADVICE_RDP;
  if (e.service === 'Scansione di porte') return ADVICE_SCAN;
  if (e.fingerprint != null && e.password == null && e.level === 'alto') return ADVICE_KEY;
  if (e.service === 'Condivisione file' && what.includes('SMB1')) return ADVICE_SMB1;
  if (e.service === 'Condivisione file' && e.level === 'medio' && !what.startsWith('Si è collegato')) return ADVICE_SHARE_MEDIO;
  if (Object.hasOwn(ADVICE_SERVICE, e.service)) return ADVICE_SERVICE[e.service];
  return ADVICE[e.level];
}

// ---- Navigation: one place changes `nav`, and the browser history follows.
function go(change, replace) {
  const onlyViews = Object.keys(change).every(k => k === 'views'), before = nav;
  nav = { ...nav, ...change };
  // depth: how many steps back lead to the page as it was before the panel opened.
  // A new filter or section while it is open must survive closing it: then no step back.
  if (!nav.views.length || !onlyViews) nav.depth = 0;
  else if (!replace) nav.depth = !before.views.length ? 1 : before.depth ? before.depth + 1 : 0;
  history[replace ? 'replaceState' : 'pushState'](nav, '');
  if (before.tab !== nav.tab || before.f !== nav.f) limit = 100;
  if (before.f !== nav.f) delete tabScroll.history;  // another list: start from the top
  if (viewKey(before.views.at(-1)) !== viewKey(nav.views.at(-1))) reveal = null;
  render(); syncPanel();
}
const viewKey = v => v ? [v.type, v.id, v.ip, v.word].join('|') : '';
function restore(state) {
  const before = JSON.stringify([nav.tab, nav.f]);
  const ok = state && TABS[state.tab] && Array.isArray(state.views) && state.f;
  nav = ok ? { tab: state.tab, f: { ...NO_FILTER, ...state.f }, views: state.views.filter(v => Object.hasOwn(VIEWS, v?.type)), depth: state.depth || 0 } : { tab: 'devices', f: NO_FILTER, views: [], depth: 0 };
  if (JSON.stringify([nav.tab, nav.f]) !== before) limit = 100;  // closing a detail keeps the list as long as it was
  reveal = null;
}
addEventListener('popstate', e => { restore(e.state); render(); syncPanel(); });

// ---- Panel: beside the page on wide screens, a window over it on narrow ones.
function openPanel(view, push) {
  if (!push) opener = document.activeElement?.dataset?.key ?? null;
  // Another row clicked while the panel is open takes the place of the first: Back still closes.
  go({ views: push ? [...nav.views, view] : [view] }, !push && nav.views.length > 0);
  $('panel').scrollTop = 0;
}
function syncPanel() {
  const p = $('panel');
  if (!data) return;
  if (!nav.views.length) { if (p.open) closePanel(); return; }
  if (!p.open) showPanel();
}
function showPanel() {
  const p = $('panel');
  if (!p.open) wide.matches ? p.show() : p.showModal();
  document.body.classList.toggle('side', wide.matches);
  panelUp = true;
}
function back() {
  if (nav.depth > 1) history.back(); else go({ views: nav.views.slice(0, -1) }, true);
  $('panel').scrollTop = 0;
}
function step(e) {
  if (!e) return;
  go({ views: [...nav.views.slice(0, -1), { ...nav.views.at(-1), id: e.id }] }, true);
  $('panel').scrollTop = 0;
}
const VIEWS = { event: eventView, device: deviceView, top: topView, glossary: glossaryView, settings: settingsView, status: statusView, shortcuts: shortcutsView, alerts: alertsView,
  table: tableView, report: reportView, faq: faqView, wizard: wizardView, practice: practiceView, news: newsView, scenes: scenesView };
function renderPanel() {
  near = null;
  let body = null;
  while (nav.views.length && !(body = VIEWS[nav.views.at(-1).type](nav.views.at(-1)))) {  // the event left the log
    nav = { ...nav, views: nav.views.slice(0, -1), depth: 0 }; history.replaceState(nav, '');
  }
  if (!body) return;
  const btn = (name, text, key, fn) => { const b = keyed(button('icon', fn ?? (() => {}), icon(name)), key); b.title = text; b.setAttribute('aria-label', text); b.disabled = !fn; return b; };
  const at = near;
  $('pbody').replaceChildren(el('div', 'phead', nav.views.length > 1 ? btn('back', 'Indietro', 'p-back', back) : null, el('span', 'grow'),
    at ? btn('left', 'Evento precedente', 'p-older', at.older && (() => step(at.older))) : null,
    at ? btn('right', 'Evento successivo', 'p-newer', at.newer && (() => step(at.newer))) : null,
    btn('close', 'Chiudi', 'p-close', closePanel)), ...body.filter(Boolean));
}
$('panel').onclick = e => { if ($('panel').matches(':modal') && outside(e)) closePanel(); };
$('panel').onkeydown = e => {
  if (e.key === 'Escape' && !$('panel').matches(':modal')) return closePanel();
  if (e.altKey || e.ctrlKey || e.metaKey || !near) return;
  if (e.key === 'ArrowLeft') step(near.older);
  if (e.key === 'ArrowRight') step(near.newer);
};
// The browser reports a closed window late, so our own buttons do not wait for it.
function closePanel() { $('panel').close(); panelClosed(); }
$('panel').onclose = () => { if (!$('panel').open) panelClosed(); };  // Esc; if open, a resize reopened it
function panelClosed() {
  if (!panelUp) return;
  panelUp = false;
  document.body.classList.remove('side'); document.body.append($('snack'));
  if (nav.views.length) {  // closed by the user, not by Back
    const steps = nav.depth;
    nav = { ...nav, views: [], depth: 0 };
    if (steps) history.go(-steps); else history.replaceState(nav, '');
  }
  render(); focusKey(opener);
}
// Not while a form is open: the panel would come back on top of it.
function adaptPanel() {
  const p = $('panel');
  if (p.open && !$('dialog').open && p.matches(':modal') === wide.matches) { p.close(); showPanel(); }
}
wide.onchange = adaptPanel;
$('dialog').onclose = adaptPanel;

const panelTitle = (glyphName, text) => { const h = el('h2', '', text); h.id = 'ptitle'; return el('div', 'ptitle', el('span', 'dot', icon(glyphName)), h); };
const act = (key, text, fn) => keyed(button('btn text', fn, text), 'p-' + key);
async function copy(text, done) {
  try { await navigator.clipboard.writeText(text); snack(done); } catch { snack('Copia non riuscita: seleziona il testo e premi Ctrl+C'); }
}
function field(dl, name, value, opt = {}) {
  if (value == null) return;
  const dd = el('dd', (opt.mono ? 'mono' : '') + (opt.copy ? ' withcopy' : ''), opt.copy ? el('span', '', value || '(vuoto)') : value || '(vuoto)');
  if (opt.copy) {
    const b = keyed(button('copy', () => copy(clean(opt.copy), 'Copiato'), icon('copy')), 'p-copy' + name);
    b.title = 'Copia'; b.setAttribute('aria-label', 'Copia ' + name.toLowerCase());
    dd.append(b);
  }
  if (opt.tech) dd.append(el('div', 'tech', opt.tech));
  dl.append(el('dt', '', name), dd);
}
const term = (word, text = word) => keyed(button('term', () => openPanel({ type: 'glossary', word }, $('panel').open), text), 'p-term' + word);
function routerLink() {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(data.router ?? '')) return null;
  const a = el('a', 'btn text tap', 'Apri la pagina del router');
  a.href = 'http://' + data.router + '/'; a.target = '_blank'; a.rel = 'noopener noreferrer';
  return keyed(a, 'p-router');
}

const ofDevice = ip => data.events.filter(e => e.source === ip);
function stepsFor(ip, evs) {
  if (ip && ip === data.pc) return STEPS.mio;
  const logins = evs.filter(e => e.level === 'alto'), shareOnly = logins.length > 0 && logins.every(e => e.service === 'Condivisione file');
  const kind = ip && ip === data.router ? (logins.length ? 'routerAlto' : 'router')
    : known(ip) ? (logins.length ? 'notoAlto' : 'noto')
    : shareOnly ? 'condivisione' : logins.length ? 'ignotoAlto' : 'ignoto';
  // On the file share Windows sends the name by itself: no password alarm for that alone.
  return [...(evs.some(e => usesMyName(e) && e.service !== 'Condivisione file') ? STEPS.tuoNome : []), ...STEPS[kind]];
}
function stepsList(ip, evs) {
  const last = Date.parse(data.events.find(e => e.source === ip)?.time), done = Object.hasOwn(stepMap, ip) ? stepMap[ip] : {};
  return el('ol', 'steps', ...stepsFor(ip, evs).map(([id, text]) => {
    const box = keyed(el('input'), 'p-step' + id);
    // A tick is good until something new happens over a day later.
    box.type = 'checkbox'; box.checked = !!done[id] && !(last > done[id] + DAY);
    box.onchange = () => {
      const next = { ...done };
      if (box.checked) next[id] = Date.now(); else delete next[id];
      stepMap[ip] = next; store.set('steps', stepMap); render();
    };
    return el('li', '', el('label', '', box, el('span', '', text)));
  }));
}
const allEvents = ip => act('all', 'Vedi tutti i suoi eventi', () => {
  go({ tab: 'history', f: { ...NO_FILTER, ip }, ...($('panel').matches(':modal') ? { views: [] } : {}) });
  scrollTo(0, 0);
});
const shownPw = v => showPw || reveal === viewKey(v);
const toggleReveal = v => { reveal = reveal === viewKey(v) ? null : viewKey(v); coverLater(); render(); };

function eventView(v) {
  const e = data.events.find(x => x.id === v.id) ?? (lastCopy?.id === v.id ? lastCopy : null);
  if (!e) return null;
  lastCopy = e;
  const evs = v.list === 'history' ? historyRows() : ofDevice(e.source), i = evs.findIndex(x => x.id === e.id);
  near = { older: i < 0 ? null : evs[i + 1], newer: i < 0 ? null : evs[i - 1] };
  const dl = el('dl'), share = e.service === 'Condivisione file', show = shownPw(v), device = { type: 'device', ip: e.source };
  field(dl, 'Quando', timeEl(e.time), { tech: exact(e.time) });
  field(dl, 'Da', e.source ? keyed(button('term', () => openPanel(device, true), label(e.source)), 'p-dev') : label(e.source), { copy: e.source, tech: label(e.source).includes(e.source) ? null : e.source });
  const word = e.service.startsWith('Porta ') ? 'porta' : e.service === 'Scansione di porte' ? 'scansione' : e.service;
  field(dl, 'Servizio', GLOSSARY.some(([w]) => w.toLowerCase() === word.toLowerCase()) ? term(word, e.service) : e.service);
  field(dl, 'Porte provate', e.ports);  // ignored when the event has no ports
  if (e.port != null) field(dl, 'Porta', e.port, { mono: true });
  field(dl, 'Utente provato', e.user, { mono: true, copy: e.user });
  field(dl, 'Computer', e.device, { mono: true, copy: e.device });
  if (e.password != null) field(dl, 'Password provata', el('span', '', show ? e.password || '(vuota)' : '••••••••', ' ', showPw ? null : act('reveal', show ? 'Nascondi' : 'Mostra', () => toggleReveal(v))), { mono: true });
  const program = programName(e.client);
  field(dl, 'Programma usato', program ?? e.client, { tech: program ? e.client : null });
  field(dl, toolLabel(e.tool), e.tool);
  field(dl, 'Dialetto SMB', e.dialect);
  field(dl, 'Impronta della chiave', e.fingerprint, { mono: true, copy: e.fingerprint });
  field(dl, 'Protocollo', e.protocol);
  field(dl, 'Nome chiesto', e.asked, { mono: true });
  return [panelTitle(glyph(e), e.what),
    usesMyName(e) ? el('div', 'warnbox', 'Il nome utente provato è uno dei tuoi. ' + (share ? 'Se è un tuo dispositivo, Windows può averlo inviato da solo.' : 'Chi lo ha scritto potrebbe conoscerti.')) : null,
    dl, el('h3', '', 'Cosa significa'),
    el('p', '', adviceOf(e)),
    el('p', 'tech', service(e.service).text),
    el('h3', '', 'Cosa fare'), stepsList(e.source, [e]),
    el('div', 'pactions', e.source ? act('device', 'Scheda del dispositivo', () => openPanel(device, true)) : null, e.source ? allEvents(e.source) : null,
      e.user && !mine(e) && !usesMyName(e) ? act('myname', 'È un mio nome utente', () => { const before = myNames; saveMyNames([...myNames, clean(e.user).slice(0, 60)]); undoable('Aggiunto ai tuoi nomi', () => saveMyNames(before)); }) : null,
      mine(e) ? null : routerLink(), act('copyevent', 'Copia evento', () => copy(eventText(data.events.find(x => x.id === e.id) ?? e), 'Evento copiato')),
      act('words', 'Parole tecniche', () => openPanel({ type: 'glossary' }, true)))];
}
const openEvent = e => openPanel({ type: 'event', id: e.id, list: nav.tab === 'history' ? 'history' : 'device' });

function tally(values) {
  const m = new Map();
  for (const x of values) m.set(x, (m.get(x) ?? 0) + 1);
  return [...m].sort((a, b) => b[1] - a[1]);
}
function topList(rows, text) {
  return el('ol', 'top', ...rows.slice(0, 10).map(([value, n]) => {
    const bar = el('meter'); bar.max = rows[0][1]; bar.value = n; bar.setAttribute('aria-hidden', 'true');
    return el('li', '', el('span', '', text(value)), el('b', '', String(n)), bar);
  }));
}
function mostTried(evs, v) {
  const users = tally(evs.filter(e => e.user).map(e => e.user)), words = tally(evs.filter(e => e.password != null).map(e => e.password)), show = shownPw(v);
  const rest = rows => rows.length > 10 ? el('p', 'tech', 'E altri ' + (rows.length - 10) + '.') : null;
  return [users.length ? el('h3', '', 'Nomi utente più provati') : null, users.length ? topList(users, x => x) : null, rest(users),
    ...credentialNotes(evs),
    words.length ? el('h3', '', 'Password più provate') : null, words.length ? topList(words, x => show ? x || '(vuota)' : '••••••••') : null, rest(words),
    words.length && !showPw ? el('div', 'pactions', act('reveal', show ? 'Nascondi le password' : 'Mostra le password', () => toggleReveal(v))) : null];
}
// Text to paste in a message: attacker's words are cleaned, passwords are never included.
function report(ip, evs) {
  const set = f => [...new Set(evs.map(f).filter(Boolean).map(x => clean(x).slice(0, 60)))], logins = evs.filter(e => e.level === 'alto').length;
  const some = a => a.slice(0, 10).join(', ') + (a.length > 10 ? ' e altri ' + (a.length - 10) : ''), users = set(e => e.user), devices = set(e => e.device);
  const words = evs.filter(e => e.password != null).length;
  return ['Honeypot: ' + label(ip) + (label(ip).includes(ip) ? '' : ' (' + ip + ')'),
    'Primo contatto: ' + exact(evs.at(-1).time), 'Ultimo contatto: ' + exact(evs[0].time),
    'Eventi: ' + evs.length + ', di cui ' + count(logins, 'tentativo di accesso', 'tentativi di accesso'),
    'Servizi toccati: ' + some(set(e => e.service)),
    users.length ? 'Nomi utente provati: ' + some(users) : null, devices.length ? 'Nome del computer (può essere falso): ' + some(devices) : null,
    words ? 'Password provate: ' + words + ' (non incluse)' : null].filter(Boolean).join('\n');
}
// The event as plain text for a message: the password itself is never included.
function eventText(e) {
  const t = x => clean(x ?? ''), program = programName(e.client);
  return ['Evento: ' + t(e.what), 'Quando: ' + exact(e.time), 'Dispositivo: ' + t(label(e.source)) + (e.source ? ' (' + t(e.source) + ')' : ''), 'Servizio: ' + t(e.service),
    e.port != null ? 'Porta: ' + t(e.port) : null, e.user ? 'Utente provato: ' + t(e.user) : null, e.device ? 'Computer: ' + t(e.device) : null,
    e.client ? 'Programma: ' + t(program ?? e.client) : null, e.tool ? toolLabel(e.tool) + ': ' + t(e.tool) : null, e.dialect ? 'Dialetto SMB: ' + t(e.dialect) : null,
    e.fingerprint ? 'Impronta della chiave: ' + t(e.fingerprint) : null, e.protocol ? 'Protocollo: ' + t(e.protocol) : null, e.asked ? 'Nome chiesto: ' + t(e.asked) : null,
    'Password provata: ' + (e.password != null ? 'sì' : 'no')].filter(Boolean).join('\n');
}
function deviceView(v) {
  const ip = v.ip, evs = ofDevice(ip), own = ip === data.pc, dl = el('dl');
  if (!evs.length) return [panelTitle(typeIcon(ip), label(ip)), el('p', '', 'I suoi eventi non sono più nel registro.')];
  const logins = evs.filter(e => e.level === 'alto').length, list = f => [...new Set(evs.map(f).filter(Boolean))], computers = list(e => e.device), programs = list(e => e.client);
  const guess = suggested(ip), type = typeOf(ip);
  field(dl, 'Indirizzo', ip, { mono: true, copy: ip });
  field(dl, 'Tipo', type ? TYPES[type] : 'Non indicato');
  field(dl, 'Primo contatto', timeEl(evs.at(-1).time), { tech: exact(evs.at(-1).time) });
  field(dl, 'Ultimo contatto', timeEl(evs[0].time), { tech: exact(evs[0].time) });
  field(dl, 'Eventi', evs.length + (logins ? ', di cui ' + count(logins, 'tentativo di accesso', 'tentativi di accesso') : ', nessun tentativo di accesso'));
  field(dl, 'Servizi', list(e => e.service).join(', '));
  if (computers.length) field(dl, 'Computer', computers.slice(0, 5).join(', ') + (computers.length > 5 ? ' e altri ' + (computers.length - 5) : ''), { mono: true, copy: computers[0] });
  if (programs.length) field(dl, 'Programmi', [...new Set(programs.map(c => programName(c) ?? c))].slice(0, 5).join(', '));
  const tools = list(e => e.tool);
  if (tools.length) field(dl, tools.every(t => /^Windows /.test(t)) ? 'Versioni dichiarate' : 'Strumenti riconosciuti', tools.slice(0, 5).join(', '));
  return [panelTitle(typeIcon(ip), label(ip)), el('p', '', summary(evs, ip) + '.'),
    evs.some(usesMyName) ? el('div', 'warnbox', 'Ha provato un nome utente che è tuo.') : null,
    Object.hasOwn(noteMap, ip) ? el('div', 'quote', noteMap[ip]) : null, dl,
    ...deviceInsight(ip, evs),
    guess && !own && !Object.hasOwn(names, ip) ? el('p', 'tech', 'Dice di chiamarsi «' + guess + '». Il nome lo sceglie lui: può essere falso.') : null,
    el('div', 'pactions', act('name', Object.hasOwn(names, ip) ? 'Cambia nome e tipo' : 'Dai un nome', () => rename(ip)),
      act('note', Object.hasOwn(noteMap, ip) ? 'Cambia nota' : 'Scrivi una nota', () => editNote(ip)),
      own ? null : act('known', known(ip) ? 'Non lo conosco più' : 'Lo conosco', () => toggleKnown(ip)),
      own ? null : act('pin', pinned(ip) ? 'Togli dall’evidenza' : 'Metti in evidenza', () => togglePin(ip)), allEvents(ip),
      act('exportdevice', 'Esporta i suoi eventi', () => exportDevice(ip)),
      act('report', 'Copia riassunto', () => copy(report(ip, ofDevice(ip)), 'Riassunto copiato, senza password')), own ? null : routerLink()),
    el('h3', '', 'Cosa fare'), stepsList(ip, evs), ...mostTried(evs, v)];
}
function topView(v) {
  const evs = data.events.filter(e => !mine(e)), any = evs.some(e => e.user || e.password != null);
  return [panelTitle('key', 'Nomi e password più provati'), el('p', '', any ? 'Da tutti gli altri dispositivi, senza le tue prove.' : 'Nessun altro dispositivo ha ancora provato un nome o una password.'),
    ...mostTried(evs, v), el('div', 'pactions', act('mynames', 'I miei nomi utente', editMyNames))];
}
function glossaryView({ word }) {
  const first = GLOSSARY.filter(([w]) => w.toLowerCase() === word?.toLowerCase()), rest = GLOSSARY.filter(x => !first.includes(x));
  return [panelTitle('unknown', 'Parole tecniche'), ...[...first, ...rest].flatMap(([w, text]) => [el('h3', '', w[0].toUpperCase() + w.slice(1)), el('p', '', text)])];
}

// ---- Forms: they stay in their own window, so new events never erase what is being typed.
function form(title, text, input, save, ...extra) {
  input.onkeydown = e => { if (e.key === 'Enter' && input.tagName === 'INPUT') save(); };
  show(el('h2', '', title), el('p', '', text), input, ...extra,
    el('div', 'foot', button('btn text', () => $('dialog').close(), 'Annulla'), button('btn text', save, 'Salva')));
  input.focus();
}
function textInput(value, placeholder, name, max, tag = 'input') {
  const input = el(tag);
  if (tag === 'input') input.type = 'text';
  input.maxLength = max; input.value = value; input.placeholder = placeholder; input.setAttribute('aria-label', name);
  return input;
}
function rename(ip) {
  const input = textInput(Object.hasOwn(names, ip) ? names[ip] : '', 'Per esempio: Telefono di casa', 'Nome del dispositivo', 40), guess = suggested(ip);
  let type = Object.hasOwn(typeMap, ip) ? typeMap[ip] : null;
  const chips = Object.entries(TYPES).map(([k, text]) => {
    const b = button('chip', () => { type = type === k ? null : k; mark(); }, icon(TYPE_ICONS[k]), text);
    b.dataset.type = k;
    return b;
  });
  const mark = () => chips.forEach(b => b.setAttribute('aria-pressed', b.dataset.type === type));
  mark();
  form('Nome e tipo di ' + ip, 'Li vedi solo tu. Servono a riconoscerlo la prossima volta.', input, () => {
    const v = input.value.trim();
    if (v) names[ip] = v; else delete names[ip];
    if (type) typeMap[ip] = type; else delete typeMap[ip];
    store.set('names', names); store.set('types', typeMap); haystack = new WeakMap(); $('dialog').close(); render(); snack('Salvato');
  }, guess ? el('div', 'types', button('chip', () => { input.value = guess; input.focus(); }, 'Usa «' + guess + '»')) : null, el('h3', '', 'Tipo'), el('div', 'types', ...chips));
}
function editNote(ip) {
  const input = textInput(Object.hasOwn(noteMap, ip) ? noteMap[ip] : '', 'Per esempio: è la TV del salotto, comprata a maggio', 'Nota', 500, 'textarea');
  form('Nota su ' + label(ip), 'La vedi solo tu e resta in questo browser.', input, () => {
    const v = input.value.trim();
    if (v) noteMap[ip] = v; else delete noteMap[ip];
    store.set('notes', noteMap); $('dialog').close(); render(); snack(v ? 'Nota salvata' : 'Nota rimossa');
  });
}
function saveMyNames(list) { myNames = [...new Set(list)]; store.set('mynames', myNames); render(); }
function editMyNames() {
  const input = textInput(myNames.join(', '), 'Per esempio: mario, mario.rossi', 'I tuoi nomi utente', 300);
  form('I miei nomi utente', 'Separali con una virgola. Se qualcuno ne prova uno, te lo segnalo. Restano in questo browser: non scrivere password.', input, () => {
    saveMyNames(input.value.split(',').map(x => x.trim()).filter(Boolean)); $('dialog').close(); snack('Salvato');
  });
}
function setKnown(ip, on) {
  if (on) knownMap[ip] = true; else delete knownMap[ip];
  store.set('known', knownMap);
}
function toggleKnown(ip) {
  const was = known(ip);
  setKnown(ip, !was); render();
  undoable(was ? 'Non è più tra i conosciuti' : 'Segnato come conosciuto', () => setKnown(ip, was));
}
const pinned = ip => !!ip && Object.hasOwn(pinMap ?? {}, ip) && !!pinMap[ip];
function togglePin(ip) {
  pinMap ??= {};
  if (pinned(ip)) delete pinMap[ip]; else pinMap[ip] = true;
  store.set('pins', pinMap); render();
  snack(pinned(ip) ? 'Messo in evidenza' : 'Tolto dall’evidenza');
}
// Marks the events seen so far of these devices only: the others keep their warning.
function markSeen(ips) {
  const before = { ...seenBy };
  for (const ip of ips) seenBy[ip] = data.events.find(e => e.source === ip).time;
  store.set('seenBy', seenBy); render();
  undoable('Segnato come controllato', () => { seenBy = before; store.set('seenBy', seenBy); });
}

function hero(cls, glyphName, title, text, ...actions) {
  actions = actions.flat().filter(Boolean);
  const inText = a => a.tagName === 'PRE' || a.tagName === 'OL';
  actions.forEach((a, i) => { if (!inText(a)) a.dataset.key ??= 'h' + i; });
  $('hero').className = 'hero ' + cls;
  $('hero').replaceChildren(icon(glyphName), el('h2', '', title), el('div', '', el('p', '', text), ...actions.filter(inText)),
    el('div', 'actions', ...actions.filter(a => !inText(a))));
}
function summary(events, ip, news) {
  const s = source(ip), auto = !!ip && s.automatic != null && (!news || s.automatic > seenOf(ip));
  const logins = events.filter(e => e.level === 'alto').length;
  if (logins) return count(logins, 'tentativo di accesso', 'tentativi di accesso') + (auto ? ' in modo automatico' : '');
  const probes = events.filter(e => e.level === 'medio').length;
  return probes ? 'Ha controllato le porte ' + count(probes, 'volta', 'volte') + ', senza provare ad accedere'
    : events.every(e => e.service === 'Pagina web') ? 'Ha solo aperto la pagina' : 'Ha fatto solo richieste leggere, senza provare ad accedere';
}
function renderHero() {
  const news = data.events.filter(fresh), byIp = byDevice(news);
  const tones = new Map([...byIp].map(([ip, es]) => [ip, tone(es)]));
  const ofTone = t => [...tones].filter(([, x]) => x === t).map(([ip]) => ip);
  const reds = ofTone('red'), yellows = ofTone('yellow'), calms = ofTone('calm');
  const hot = [...reds, ...yellows].reduce((n, ip) => n + byIp.get(ip).length, 0);
  const off = data.service !== 'active';
  document.title = (hot ? '(' + hot + ') ' : '') + 'Honeypot';
  setFavicon(off || reds.length ? 'bad' : yellows.length ? 'warn' : 'good');
  if (off) return hero('bad', 'alert', 'L’honeypot è spento', 'In questo momento non registra nulla. Stacca e riattacca la scheda, poi aspetta un minuto.');
  const openHot = () => { [...reds, ...yellows].forEach(ip => open.add(ip)); go({ tab: 'devices' }, nav.tab === 'devices'); $('view').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  if (reds.length) {
    const rn = news.filter(e => tones.get(e.source) === 'red'), single = reds.length === 1 ? reds[0] : null;
    const scanNow = single !== null && source(single).scan != null && source(single).scan > seenOf(single);
    return hero('bad', 'alert', single !== null ? label(single) + ' ha provato a entrare' : reds.length + ' dispositivi hanno provato a entrare',
      summary(rn, single, true) + ', l’ultima volta ' + when(rn[0].time) + '. ' + (rn.some(usesMyName) ? 'Tra i nomi provati c’è uno dei tuoi. ' : '') + (scanNow ? 'Ha anche provato molte porte o molti servizi in poco tempo. ' : '')
      + (single !== null && known(single) ? 'Lo conosci, ma non dovrebbe provare ad accedere: potrebbe essere infetto.' : 'Controlla se riconosci ' + (single !== null ? 'questo dispositivo.' : 'questi dispositivi.')),
      button('btn filled', openHot, single !== null ? 'Vedi cosa ha fatto' : 'Vedi cosa hanno fatto'), button('btn text', () => markSeen(reds), 'Ho controllato'));
  }
  if (yellows.length) {
    const yn = news.filter(e => tones.get(e.source) === 'yellow'), single = yellows.length === 1 ? yellows[0] : null;
    return hero('warn', 'door', single !== null ? label(single) + ' ha controllato l’honeypot' : yellows.length + ' dispositivi hanno controllato l’honeypot',
      'Nessuno ha provato ad accedere: ' + (single !== null ? 'ha solo toccato' : 'hanno solo toccato') + ' l’honeypot, l’ultima volta ' + when(yn[0].time) + '.'
      + (yellows.includes(data.router) ? ' ' + ROUTER_NOTE : ''),
      button('btn filled', openHot, single !== null ? 'Vedi cosa ha fatto' : 'Vedi cosa hanno fatto'), button('btn text', () => markSeen(yellows), 'Ho controllato'),
      single ? keyed(button('btn text', () => toggleKnown(single), 'Lo conosco'), 'hk') : null);
  }
  if (calms.length) {
    const cn = news.filter(e => tones.get(e.source) === 'calm'), single = calms.length === 1 ? calms[0] : null;
    return hero('good', 'shield', 'Tutto tranquillo', single !== null
      ? label(single) + ' ' + summary(cn, single, true).replace(/^Ha /, 'ha ') + ', ' + when(cn[0].time) + '. Lo conosci già: nessun problema.'
      : calms.length + ' dispositivi conosciuti hanno toccato l’honeypot, l’ultima volta ' + when(cn[0].time) + '. Li conosci già: nessun problema.',
      button('btn text', () => markSeen(calms), 'Ho controllato'));
  }
  const others = data.events.some(e => !mine(e)), own = data.events.filter(e => mine(e) && day(e.time) === 'Oggi').length;
  return hero('good', 'shield', others ? 'Nessuna novità' : 'Tutto tranquillo',
    (others ? 'Hai già visto tutti gli eventi degli altri dispositivi.' : 'Nessun altro dispositivo ha toccato l’honeypot.')
    + (own ? ' Oggi ci sono ' + count(own, 'evento', 'eventi') + ' da questo PC, probabilmente prove tue.' : ''));
}

// A steady colour for each address, only to recognise it at a glance.
function who(ip) {
  let h = 7;
  for (const c of ip) h = (h * 31 + c.charCodeAt(0)) % 9973;
  return ip ? el('i', 'who c' + h % 8) : null;
}
const emptyBox = (glyphName, title, text) => el('div', 'emptybox', icon(glyphName), el('b', '', title), el('p', '', text));
function item(e, withSource) {
  const parts = [e.service];
  if (e.user != null) parts.push('utente «' + (e.user || 'vuoto').slice(0, 60) + '»');
  if (e.password != null && showPw) parts.push('password «' + (e.password || 'vuota').slice(0, 60) + '»');
  const b = button('item ' + e.level + (nav.views.at(-1)?.id === e.id ? ' sel' : ''), () => openEvent(e), el('span', 'dot', icon(glyph(e))),
    el('span', 'main', el('b', '', e.what), withSource ? el('span', 'tag ' + e.level, TAG[e.level]) : null, el('span', '', ...highlight(parts.join(' · '))), withSource ? el('span', '', who(e.source), ...highlight(label(e.source))) : null),
    el('span', 'end', timeEl(e.time, withSource)));
  b.dataset.key = 'e' + e.id;
  return b;
}
// A group of one event is a plain row; a group of more is a button that opens its single events.
function rowNodes(row, withSource) {
  if (row.length === 1) return [item(row[0], withSource)];
  const e = row[0], g = e.group, isOpen = openGroups.has(g), n = row.length;
  const b = keyed(button('item ' + e.level, () => { isOpen ? openGroups.delete(g) : openGroups.add(g); render(); },
    el('span', 'dot', icon(glyph(e))),
    el('span', 'main', el('b', '', e.what), withSource ? el('span', 'tag ' + e.level, TAG[e.level]) : null,
      el('span', '', e.service + ' · ' + (e.level === 'alto' ? count(n, 'tentativo', 'tentativi') : count(n, 'volta', 'volte')) + ' ' + during(row)),
      withSource ? el('span', '', who(e.source), label(e.source)) : null),
    el('span', 'end', timeEl(e.time, withSource)), el('span', 'chev', icon('down'))), 'g' + g);
  b.setAttribute('aria-expanded', isOpen);
  if (!isOpen) return [b];
  return [b, el('div', 'sub', ...row.slice(0, 100).map(x => item(x, false)), n > 100 ? el('p', 'empty', 'Altri ' + (n - 100) + ' non sono mostrati.') : null)];
}
function card(ip, es) {
  const expanded = open.has(ip), own = mine(es[0]), news = es.filter(fresh), t = tone(news), s = source(ip);
  const services = [...new Set(es.map(e => e.service))].join(', ');
  const worst = es.some(e => e.level === 'alto') ? 'alto' : es.some(e => e.level === 'medio') ? 'medio' : 'basso';
  const tags = el('span', 'tags', el('span', 'tag ' + worst, TAG[worst]), known(ip) ? el('span', 'tag known', 'Conosciuto') : null, pinned(ip) ? el('span', 'tag pin', 'In evidenza') : null,
    es.some(usesMyName) ? el('span', 'tag alto', 'Usa un tuo nome') : null,
    !own && s.automatic != null ? el('span', 'tag alto', 'Attacco automatico') : null, !own && s.scan != null ? el('span', 'tag medio', 'Scansione') : null);
  const head = button('head', () => { if (expanded) open.delete(ip); else { open.add(ip); justOpened = 'd' + ip; } render(); },
    el('span', 'dot', icon(typeIcon(ip))),
    el('span', 'main', el('b', '', who(ip), label(ip)), el('span', '', summary(es, ip)), el('span', '', (label(ip).includes(ip) ? '' : ip + ' · ') + services), tags),
    el('span', 'end', timeEl(es[0].time), el('br'),
      news.length ? el('span', 'badge' + (t === 'red' ? '' : t === 'yellow' ? ' warn' : ' neutral'), count(news.length, 'nuovo', 'nuovi')) : null),
    el('span', 'chev', icon('down')));
  head.setAttribute('aria-expanded', expanded); head.dataset.key = 'd' + ip;
  const out = el('section', 'card' + (t === 'red' ? ' alert' : t === 'yellow' ? ' watch' : '') + (!own && es.some(e => e.level === 'alto') ? ' alto' : ''), head);
  if (expanded) {
    const groups = grouped(es);
    const tools = ip ? el('div', 'tools',
      keyed(button('btn text', () => openPanel({ type: 'device', ip }), 'Scheda del dispositivo'), 's' + ip),
      keyed(button('btn text', () => rename(ip), Object.hasOwn(names, ip) ? 'Cambia nome' : 'Dai un nome'), 'r' + ip),
      own ? null : keyed(button('btn text', () => toggleKnown(ip), known(ip) ? 'Non lo conosco più' : 'Lo conosco'), 'k' + ip),
      own ? null : keyed(button('btn text', () => togglePin(ip), pinned(ip) ? 'Togli dall’evidenza' : 'Metti in evidenza'), 'pin' + ip),
      !own && news.length ? keyed(button('btn text', () => markSeen([ip]), 'Ho controllato'), 'c' + ip) : null) : null;
    const notes = [ip && Object.hasOwn(noteMap, ip) ? el('p', 'note', 'Nota: ' + noteMap[ip]) : null, ip && ip === data.router ? el('p', 'note', ROUTER_NOTE) : null,
      !own && s.automatic != null ? el('p', 'note', 'Troppi tentativi e troppo veloci per una persona: è un ', term('attacco automatico'), '.') : null,
      !own && s.scan != null ? el('p', 'note', 'Ha provato molte porte o molti servizi in poco tempo: è una ', term('scansione'), ', cerca un punto debole.') : null];
    out.append(el('div', 'inner', tools, ...notes, ...groups.slice(0, 50).flatMap(g => rowNodes(g, false)),
      groups.length > 50 ? el('p', 'empty', 'Mostro gli ultimi 50 di ' + groups.length + '. Gli altri sono nella cronologia.') : null));
  }
  return out;
}
// After the last visit: what other devices did since then. Closing it lasts until the page is reloaded.
function missedCard() {
  const news = !missedClosed && lastVisit ? data.events.filter(e => e.time > lastVisit && !mine(e)) : [];
  if (!news.length) return null;
  const devs = new Set(news.map(e => e.source)).size, logins = news.filter(e => e.level === 'alto').length;
  return el('section', 'card', el('h3', '', 'Mentre non c’eri'),
    el('p', '', count(news.length, 'evento', 'eventi') + ' da ' + count(devs, 'dispositivo', 'dispositivi') + ', di cui ' + count(logins, 'tentativo di accesso', 'tentativi di accesso') + ', dall’ultima visita.'),
    el('div', 'pactions', keyed(button('btn text', () => go({ tab: 'history', f: { ...NO_FILTER, ip: data.pc ? 'altri' : '' } }), 'Vedi'), 'missed-see'),
      keyed(button('btn text', () => { missedClosed = true; render(); }, 'Chiudi'), 'missed-close')));
}
// Shown above the page when the panel has been updated: a reload brings the new version.
function updateNotice() {
  if ($('update')) return;
  const box = el('div', 'note', 'Il pannello è stato aggiornato. ', keyed(button('btn text', () => location.reload(), 'Ricarica'), 'upd-reload'));
  box.id = 'update';
  $('view').before(box);
}
function devices() {
  const evs = shown();
  const list = [...byDevice(evs)].map(([ip, es]) => ({ ip, es, rank: rankOf(es) }))
    .sort((a, b) => a.rank - b.rank || (+pinned(b.ip) - +pinned(a.ip)) || (a.es[0].time < b.es[0].time ? 1 : -1));
  const out = [missedCard(), switchRow(), el('div', 'tools noprint', keyed(button('btn text', () => openPanel({ type: 'table' }), 'Vedi come tabella'), 'table'))];
  for (const x of list.filter(x => !mine(x.es[0]))) out.push(card(x.ip, x.es));
  if (!evs.length) out.push(emptyBox('shield', 'Nessuna visita', 'Nessuno si è ancora collegato all’honeypot. Quando succede, lo trovi qui.'));
  const own = list.find(x => mine(x.es[0]));
  if (own) out.push(el('div', 'day', 'Le tue prove'), card(own.ip, own.es));
  return out;
}
// ---- History filters
let haystack = new WeakMap();
const plain = t => clean(t).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
function words(e) {
  if (!haystack.has(e)) haystack.set(e, plain([e.source, label(e.source), TYPES[typeOf(e.source)], e.user, e.device, e.service, e.what, TAG[e.level]].filter(Boolean).join(' ')));
  return haystack.get(e);
}
// Events that pass every filter, except the one named in `skip` (to count its choices).
function filtered(f, skip) {
  const on = k => k !== skip && f[k] !== '' && f[k] !== null, now = new Date();
  const q = plain(f.q).split(/\s+/).filter(Boolean);
  const since = on('period') ? new Date(now.getFullYear(), now.getMonth(), now.getDate() - f.period + 1).toISOString() : '';
  // Asking for this PC shows it even while its tests are hidden.
  return (f.ip === data.pc && skip !== 'ip' ? data.events : shown()).filter(e =>
    (!on('level') || e.level === f.level) && (!on('service') || e.service === f.service)
    && (!on('ip') || (f.ip === 'altri' ? !mine(e) : e.source === f.ip))
    && (!since || e.time >= since) && (!on('day') || dayKey(e.time) === f.day)
    && (f.hour === null || inHour(e, f)) && q.every(w => words(e).includes(w)));
}
const inHour = (e, f) => { const d = new Date(e.time); return d.getHours() === f.hour && (d.getDay() + 6) % 7 === f.dow; };
const historyRows = () => filtered(nav.f);
const setFilter = (change, replace) => go({ f: { ...nav.f, ...change } }, replace);
const LEVELS = { alto: 'Tentativi di accesso', medio: 'Controlli delle porte', basso: 'Visite' };
const PERIODS = { 1: 'Oggi', 7: 'Ultimi 7 giorni', 30: 'Ultimi 30 giorni' };
const DAYS = ['lunedì', 'martedì', 'mercoledì', 'giovedì', 'venerdì', 'sabato', 'domenica'];
const longDay = key => { const [y, m, d] = key.split('-').map(Number); return new Date(y, m - 1, d).toLocaleDateString('it-IT', { day: 'numeric', month: 'long' }); };
const ipName = ip => ip === 'altri' ? 'Tutti tranne questo PC' : label(ip);
// The controls stay in the page and are only updated: typing and open lists are never interrupted.
function renderFind() {
  const f = nav.f, on = nav.tab === 'history';
  $('find').hidden = $('active').hidden = !on;
  if (!on) return;
  if ($('q').value.slice(0, 100) !== f.q) $('q').value = f.q;
  const changed = renderFind.f !== f;
  renderFind.f = f;
  const fill = (key, all, rows) => {
    const s = $('f-' + key), sig = JSON.stringify([all, rows]);
    if (s.dataset.sig !== sig && (changed || !(document.activeElement === s && s.value === String(f[key]) && s.options.length))) {
      s.replaceChildren(...[['', all], ...rows].map(([v, text]) => { const o = el('option', '', text); o.value = v; return o; }));
      s.dataset.sig = sig;
    }
    s.value = String(f[key]); s.classList.toggle('on', f[key] !== '');
  };
  const counted = (key, of) => { const m = new Map(tally(filtered(f, key).map(of))); if (f[key] && !m.has(f[key])) m.set(f[key], 0); return m; };
  const byPeriod = filtered(f, 'period'), now = new Date();
  fill('period', 'Sempre (' + byPeriod.length + ')', Object.entries(PERIODS).map(([n, text]) => {
    const since = new Date(now.getFullYear(), now.getMonth(), now.getDate() - n + 1).toISOString();
    return [n, text + ' (' + byPeriod.filter(e => e.time >= since).length + ')'];
  }));
  const ips = counted('ip', e => e.source), all = [...ips].reduce((n, [ip, c]) => n + (ip === 'altri' ? 0 : c), 0), own = ips.get(data.pc) ?? 0;
  ips.delete('altri');
  fill('ip', 'Tutti i dispositivi (' + all + ')', [...(data.pc ? [['altri', 'Tutti tranne questo PC (' + (all - own) + ')']] : []), ...[...ips].filter(([ip]) => ip).map(([ip, n]) => [ip, label(ip) + ' (' + n + ')'])]);
  const levels = counted('level', e => e.level);
  fill('level', 'Ogni gravità', Object.entries(LEVELS).map(([k, text]) => [k, text + ' (' + (levels.get(k) ?? 0) + ')']));
  fill('service', 'Ogni servizio', [...counted('service', e => e.service)].sort((a, b) => a[0] < b[0] ? -1 : 1).map(([k, n]) => [k, k + ' (' + n + ')']));
  const chips = [f.q && ['«' + f.q.slice(0, 40) + '»', { q: '' }], f.period && [PERIODS[f.period], { period: '' }], f.day && [longDay(f.day), { day: '' }],
    f.hour !== null && [DAYS[f.dow] + ', ore ' + f.hour + '-' + (f.hour + 1), { dow: null, hour: null }], f.ip && [ipName(f.ip), { ip: '' }],
    f.level && [LEVELS[f.level], { level: '' }], f.service && [f.service, { service: '' }]].filter(Boolean);
  $('active').replaceChildren(...chips.map(([text, off], i) => {
    const b = keyed(button('chip', () => setFilter(off), text + ' ✕'), 'x' + i);
    b.setAttribute('aria-pressed', 'true'); b.setAttribute('aria-label', 'Togli il filtro: ' + text);
    return b;
  }), ...(chips.length ? [keyed(button('btn text', () => go({ f: NO_FILTER }), 'Azzera filtri'), 'reset')] : []),
  el('span', 'count', count(historyRows().length, 'evento', 'eventi')));
}
$('q').oninput = () => setFilter({ q: $('q').value.slice(0, 100) }, true);
for (const k of ['period', 'ip', 'level', 'service']) $('f-' + k).onchange = () => setFilter({ [k]: $('f-' + k).value });

function historyView() {
  const rows = historyRows(), groups = grouped(rows);
  const out = [nav.f.ip ? null : switchRow(), ...filterBar(), el('div', 'tools noprint', keyed(button('btn text', () => openPanel({ type: 'top' }), 'Nomi e password più provati'), 'top'),
    keyed(button('btn text', exportCsv, 'Esporta per Excel'), 'csv'), keyed(button('btn text', () => openPanel({ type: 'glossary' }), 'Parole tecniche'), 'words'))];
  if (!rows.length) out.push(data.events.length ? emptyBox('search', 'Nessun evento trovato', 'Prova a togliere un filtro o a cercare una parola più breve.') : emptyBox('shield', 'Cronologia vuota', 'Quando qualcuno tocca l’honeypot, l’evento compare qui.'));
  // The separator only makes sense when there are both new and already seen rows.
  const split = !!lastVisit && groups.some(g => g[0].time > lastVisit) && groups.some(g => !(g[0].time > lastVisit));
  let last = '', box = null, sawNew = false, sawOld = false;
  for (const g of groups.slice(0, limit)) {
    const t = g[0].time, isNew = t > lastVisit;
    if (day(t) !== last) { last = day(t); box = el('div', 'card'); out.push(el('div', 'day', last), box); }
    if (split && isNew && !sawNew) { sawNew = true; box.append(el('div', 'mark', 'Novità dall’ultima visita')); }
    if (split && !isNew && !sawOld) { sawOld = true; box.append(el('div', 'mark', 'Già visti nella visita precedente')); }
    box.append(...rowNodes(g, true));
  }
  if (groups.length > limit) out.push(keyed(button('btn text', more, 'Mostra altri'), 'more'));
  return out;
}
const more = () => { limit += 200; render(); };
const atEnd = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) more(); }, { rootMargin: '400px' });
function saveFile(name, type, text) {
  const a = el('a'), url = URL.createObjectURL(new Blob([text], { type }));
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
function exportCsv() {
  const rows = historyRows();
  if (!rows.length) return snack('Non ci sono eventi da esportare');
  saveFile('honeypot-' + dayKey(new Date().toISOString()) + '.csv', 'text/csv;charset=utf-8', csvOf(rows, label, showPw));
  snack(count(rows.length, 'evento esportato', 'eventi esportati') + (showPw ? ', con le password in chiaro' : ', password nascoste'), 5000);
}

// ---- Summary: other devices only, so the owner's tests do not distort the numbers.
function summaryView() {
  const evs = data.events.filter(e => !mine(e)), now = new Date(), box = (title, ...kids) => el('section', 'panelbox', el('h3', '', title), ...kids);
  const see = f => { go({ tab: 'history', f: { ...NO_FILTER, ip: data.pc ? 'altri' : '', ...f } }); scrollTo(0, 0); };
  const stat = (n, text) => el('div', 'stat', el('b', '', String(n)), el('span', '', text));
  const today = dayKey(now.toISOString()), quiet = quietDays(evs, now), n = evs.filter(e => dayKey(e.time) === today).length, devs = new Set(evs.map(e => e.source)).size, logins = evs.filter(e => e.level === 'alto').length;
  const out = [el('div', 'stats', stat(n, n === 1 ? 'evento oggi' : 'eventi oggi'), stat(devs, devs === 1 ? 'dispositivo nel registro' : 'dispositivi nel registro'),
    stat(logins, logins === 1 ? 'tentativo di accesso' : 'tentativi di accesso'), quiet === null ? stat('–', 'nessun tentativo nel registro') : stat(quiet, quiet === 1 ? 'giorno senza tentativi' : 'giorni senza tentativi')),
  el('p', 'note', 'Le prove fatte da questo PC non sono contate. Tocca una barra o una casella per vedere gli eventi.')];
  if (!evs.length) return [...out, emptyBox('chart', 'Ancora nessun dato', 'I grafici compaiono quando un altro dispositivo tocca l’honeypot.')];
  out.push(box('Ultimi ' + barDays() + ' giorni', el('p', '', weekWords(evs, now, data.events.at(-1)?.time ?? null)), barsChart(dayStats(evs, now, barDays()), key => see({ day: key })), barDaysChoice()),
    box('Ultime 12 settimane', el('p', '', peakWords(evs, now)), weeksChart(evs, now), shareBar(evs)),
    box('Servizi più toccati', servicesChart(evs, name => see({ service: name }))),
    box('A che ora succede, negli ultimi 30 giorni', heatChart(heatStats(evs, now), (dow, hour) => see({ period: '30', dow, hour }))),
    el('div', 'tools noprint', keyed(button('btn text', () => print(), 'Stampa il riepilogo'), 'print'), keyed(button('btn text', () => openPanel({ type: 'report' }), 'Prepara un rapporto'), 'makereport'), keyed(button('btn text', () => openPanel({ type: 'top' }), 'Nomi e password più provati'), 'top')));
  return out;
}
function switchRow() {
  if (!data.events.some(e => mine(e))) return null;
  const b = button('switch', () => { hideMine = !hideMine; store.set('hideMine', hideMine); render(); }, 'Nascondi le mie prove', el('i'));
  b.setAttribute('role', 'switch'); b.setAttribute('aria-checked', hideMine);
  return keyed(b, 'hide');
}

function focusKey(key) {
  const e = key && [...document.querySelectorAll('[data-key]')].find(e => e.dataset.key === key);
  (e && !e.disabled ? e : key?.startsWith('p-') ? document.querySelector('[data-key=p-close]') : null)?.focus({ preventScroll: true });
}
// Replaces only the children that changed: the rest keeps focus, hover and scrolling.
// Kept buttons run their first handler, so handlers hold keys and read the state when clicked.
function patch(box, kids) {
  const old = [...box.children];
  let a = 0, z = 0;
  while (a < old.length && a < kids.length && old[a].isEqualNode(kids[a])) a++;
  while (z < old.length - a && z < kids.length - a && old[old.length - 1 - z].isEqualNode(kids[kids.length - 1 - z])) z++;
  const gone = old.slice(a, old.length - z), put = kids.slice(a, kids.length - z);
  if (gone.length === put.length && gone.every((o, i) => o.tagName === 'DIV' && o.className === 'card' && put[i].className === 'card')) return gone.forEach((o, i) => patch(o, [...put[i].children]));
  const next = old[old.length - z] ?? null;
  gone.forEach(o => o.remove());
  for (const k of put) box.insertBefore(k, next);
}
function once(key, cls) {
  const e = [...$('view').querySelectorAll('[data-key]')].find(e => e.dataset.key === key), target = cls === 'opening' ? e?.nextElementSibling : e;
  if (!target) return;
  target.classList.add(cls);
  setTimeout(() => target.classList.remove(cls), 2600);
}
function render() {
  if (!data) return;
  const focused = document.activeElement, key = focused?.dataset?.key, switched = render.tab !== nav.tab;
  if (switched && render.tab) tabScroll[render.tab] = scrollY;  // the old section is still on screen
  renderPanel();
  if (load.ok) renderHero();  // otherwise the box says how to connect again
  for (const t in TABS) { const b = $('tab-' + t); b.setAttribute('aria-selected', t === nav.tab); b.tabIndex = t === nav.tab ? 0 : -1; }
  $('view').setAttribute('aria-labelledby', 'tab-' + nav.tab);
  renderFind();
  const kids = (nav.tab === 'devices' ? devices() : nav.tab === 'history' ? historyView() : summaryView()).filter(Boolean);
  if (render.tab === nav.tab) {
    const was = [...$('view').querySelectorAll('details')].map(d => d.open);
    kids.flatMap(k => [...k.querySelectorAll('details')]).forEach((d, i) => { d.open = !!was[i]; });
  }
  render.tab = nav.tab;
  refreshTimes(); patch($('view'), kids);
  if (switched) scrollTo(0, tabScroll[nav.tab] ?? 0);
  atEnd.disconnect();
  const end = document.querySelector('[data-key=more]');
  if (end) atEnd.observe(end);
  if (justOpened) once(justOpened, 'opening');
  for (const e of data.events) if (arrived.has(e.id)) { once('e' + e.id, 'flash'); once('g' + e.group, 'flash'); }
  justOpened = null; arrived = new Set();
  if (key && !focused.isConnected) focusKey(key);
}
function toggles() {
  const set = (id, on, a, b, text) => { $(id).replaceChildren(icon(on ? a : b)); $(id).setAttribute('aria-pressed', on); $(id).setAttribute('aria-label', text); $(id).title = text; };
  set('eye', showPw, 'eye', 'eyeoff', showPw ? 'Nascondi le password provate' : 'Mostra le password provate');
  set('bell', notify, 'bell', 'belloff', notify ? 'Avvisi del browser attivi' : 'Avvisami quando succede qualcosa');
}
function alertUser() {
  const news = data.events.filter(e => !mine(e) && e.time > notified);
  notified = data.events.length ? data.events[0].time : notified;
  const hot = [...byDevice(news)].map(([ip, es]) => [ip, es, tone(es)]).filter(x => x[2] !== 'calm');
  if (news.length) $('news').textContent = count(news.length, 'nuovo evento', 'nuovi eventi') + ' da ' + label(news[0].source) + ': ' + news[0].what;
  const [ip, es, t] = hot.find(x => x[2] === 'red') ?? hot[0] ?? [];
  if (!es) return;
  if (alertsPaused()) return;
  if (t === 'red' && sound) beep();
  if (!notify || (t !== 'red' && alertLevel === 'red') || Notification.permission !== 'granted') return;
  const id = es[0].id;
  new Notification(t === 'red' ? 'Qualcuno ha provato a entrare' : 'Qualcuno ha controllato l’honeypot',
    { body: label(ip) + ': ' + summary(es, ip, true), tag: 'honeypot', renotify: true }).onclick = () => { window.focus(); openPanel({ type: 'event', id, list: 'device' }); };
}
// Passwords go back under cover by themselves, single ones too.
function cover() {
  if (!showPw && !reveal) return;
  showPw = false; reveal = null; toggles(); render();
}
const coverLater = () => { clearTimeout(cover.t); cover.t = setTimeout(cover, COVER_MS); };
addEventListener('blur', cover);
document.addEventListener('visibilitychange', () => { if (document.hidden) cover(); });
function setFavicon(level) {
  if (level === favLevel) return;
  favLevel = level;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${FAV[level]}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="${ICONS.shield}"/></svg>`;
  $('favicon').href = 'data:image/svg+xml,' + encodeURIComponent(svg);
}

// The box at the top when the board cannot be read: what to do, for each cause.
function connectionHero(next) {
  const g = Object.hasOwn(GUIDE, next.state) ? GUIDE[next.state] : GUIDE.disconnected;
  hero(next.state === 'stopped' || next.state === 'no-adb' ? 'bad' : '', next.state === 'denied' ? 'key' : next.state === 'stopped' ? 'alert' : 'usb', g.title,
    data ? 'Qui sotto vedi gli ultimi dati, letti alle ' + clock(load.time) + '. Riprovo da solo ogni 5 secondi.' : 'Riprovo da solo ogni 5 secondi.',
    el('ol', 'guide', ...g.steps.map(x => el('li', '', x))),
    next.state === 'denied' ? el('pre', '', authorize(next)) : null,
    next.state === 'denied' ? button('btn filled', () => copy(authorize(next), 'Comando copiato'), 'Copia comando') : null,
    button('btn ' + (next.state === 'denied' ? 'text' : 'filled'), () => { snack('Cerco la scheda…'); load(); }, 'Riprova ora'));
}
function renderState() {
  if ($('lastread')) $('lastread').textContent = lastRead();
  const live = data?.service === 'active', late = load.ok && Date.now() - load.time > 20000;
  $('state').className = 'tap ' + (load.ok && live && !late ? 'ok' : load.last ? 'bad' : '');
  $('statetext').textContent = !load.last ? 'Mi collego…' : !load.ok ? (load.time ? 'Non collegato, dati delle ' + clock(load.time) : 'Non collegato')
    : late ? 'In ritardo, ultima lettura alle ' + clock(load.time) : live ? 'Attivo, aggiornato alle ' + clock(load.time) : 'Spento';
}
async function load() {
  if (load.busy) return;  // one reading at a time, also when "Riprova ora" is pressed
  load.busy = true; clearTimeout(load.timer);
  try {
    let next;
    try { next = await (await fetch('/api/eventi' + location.search, { signal: AbortSignal.timeout(60000) })).json(); }
    catch (e) { next = { state: e.name === 'TimeoutError' ? 'disconnected' : 'stopped' }; }
    receive(next);
  } finally {
    load.busy = false; load.timer = setTimeout(load, 5000);
  }
}
function receive(next) {
  $('demo').hidden = !(next.demo || (data?.demo && next.state !== 'ok'));
  $('skeleton').hidden = true;
  if (next.build) { build0 ??= next.build; if (next.build !== build0) updateNotice(); }
  const wasOk = load.ok, today = new Date().toDateString(), changed = load.last !== next.state;
  load.ok = next.state === 'ok'; load.last = next.state;
  if (load.ok) {
    load.time = Date.now();
    // Without Wi-Fi the PC address is unknown: use the last one, or the owner's tests look like an intruder.
    if (next.pc) store.set('pc', next.pc); else next.pc = store.get('pc', null);
    const same = data && wasOk && load.day === today && JSON.stringify(data) === JSON.stringify(next), first = !data;
    if (!same) {
      if (data) { const had = new Set(data.events.map(e => e.id)); arrived = new Set(next.events.filter(e => !had.has(e.id)).slice(0, 20).map(e => e.id)); }
      data = next; haystack = new WeakMap();
      if (notified === null) notified = data.events.length ? data.events[0].time : '';
      $('content').hidden = false;
      render(); if (first) syncPanel();
      alertUser();
    }
    if (document.visibilityState === 'visible' && data.events.length) store.set('visit', data.events[0].time);
    load.day = today;
    if (first) welcome();
  } else if (changed) {
    setFavicon('off'); document.title = 'Honeypot'; connectionHero(next); render();
  }
  renderState();
}

for (const t in TABS) {
  $('tab-' + t).replaceChildren(icon(TABS[t][0]), el('span', '', TABS[t][1]));
  $('tab-' + t).onclick = () => { if (nav.tab !== t) go({ tab: t }); };
}
$('tabs').onkeydown = e => {
  const list = Object.keys(TABS), i = list.indexOf(nav.tab);
  const to = { ArrowLeft: i - 1, ArrowUp: i - 1, ArrowRight: i + 1, ArrowDown: i + 1, Home: 0, End: list.length - 1 }[e.key];
  if (to === undefined || !data) return;
  e.preventDefault();
  go({ tab: list.at(to % list.length) }, true); $('tab-' + nav.tab).focus();
};
addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k' && data && !$('dialog').open) { e.preventDefault(); return openPalette(); }
  if (e.ctrlKey || e.altKey || e.metaKey || !data || $('dialog').open || $('panel').matches(':modal') || e.target.matches?.('input, textarea, select')) return;
  const t = Object.keys(TABS)[Number(e.key) - 1];
  if (t) go({ tab: t }, nav.tab === t);
  else if (e.key === '/') { e.preventDefault(); if (nav.tab !== 'history') go({ tab: 'history' }); $('q').focus(); }
  else if (e.key === '?') openPanel({ type: 'shortcuts' });
});
$('eye').onclick = () => { showPw = !showPw; if (!showPw) reveal = null; coverLater(); toggles(); render(); snack(showPw ? 'Password visibili per 5 minuti' : 'Password nascoste'); };
$('bell').onclick = async () => {
  if (!notify && await Notification.requestPermission() !== 'granted') return data ? openPanel({ type: 'alerts' }) : snack('Il browser non permette gli avvisi per questa pagina');
  notify = !notify; store.set('notify', notify); toggles(); render();
  snack(notify ? 'Ti avviso finché questa pagina resta aperta' : 'Avvisi disattivati');
};
$('gear').replaceChildren(icon('gear')); $('gear').title = 'Impostazioni'; $('gear').setAttribute('aria-label', 'Impostazioni');
const openIfReady = type => data ? openPanel({ type }) : snack('Si apre appena la scheda risponde');
$('gear').onclick = () => openIfReady('settings');
$('state').onclick = () => openIfReady('status');
$('demo').onclick = () => openIfReady('scenes');
$('cmd').replaceChildren(icon('search')); $('cmd').title = 'Cerca un’azione (Ctrl+K)'; $('cmd').setAttribute('aria-label', 'Cerca un’azione');
$('cmd').onclick = () => data ? openPalette() : snack('Si apre appena la scheda risponde');
$('up').append(icon('up')); $('up').title = 'Torna su'; $('up').setAttribute('aria-label', 'Torna su');
$('up').onclick = () => { scrollTo({ top: 0, behavior: 'smooth' }); $('tab-' + nav.tab).focus({ preventScroll: true }); };
addEventListener('scroll', () => { $('bar').classList.toggle('scrolled', scrollY > 0); $('up').hidden = scrollY < 800; }, { passive: true });
setInterval(() => { renderState(); refreshTimes(); }, 5000);
history.scrollRestoration = 'manual';  // closing a detail must not move the page
applyPrefs(); restore(history.state);
toggles(); hero('', 'shield', 'Leggo gli eventi…', 'Un momento.'); load();
