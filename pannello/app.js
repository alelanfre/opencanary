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
  close: 'M6 6l12 12M18 6L6 18',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  belloff: 'M6 10a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7zM10 20.500h4M4 3l16 18',
};
const FAV = { good: '#2e7d32', warn: '#f9a825', bad: '#c62828', off: '#9e9e9e' };
const TAG = { alto: 'Tentativo di accesso', medio: 'Controllo delle porte', basso: 'Visita' };
const ROUTER_NOTE = 'Il router controlla spesso i dispositivi collegati alla rete: se non prova ad accedere, di solito è normale.';
const TYPE_ICONS = { telefono: 'phone', tv: 'tv', pc: 'pc', stampante: 'printer', router: 'routerbox', altro: 'unknown' };
const DAY = 24 * 3600 * 1000;
const store = { get: (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }, set: (k, v) => localStorage.setItem(k, JSON.stringify(v)) };
let data = null, tab = 'devices', filter = 'Tutti', limit = 100, showPw = false;
let seen = store.get('seen2', ''), names = store.get('names', {}), notify = store.get('notify', false), notified = null;
let knownMap = store.get('known', {}), seenBy = store.get('seenBy', {}), hideMine = store.get('hideMine', false);
let noteMap = store.get('notes', {}), typeMap = store.get('types', {}), stepMap = store.get('steps', {}), myNames = store.get('mynames', []);
let only = null;  // address whose events the history shows, or null for everyone
let views = [], opener = null;  // what the panel shows, last one on top
const wide = matchMedia('(min-width: 1100px)');  // from here on the panel sits beside the page
const lastVisit = store.get('visit', null);  // newest event seen in the previous visit
const open = new Set(), openGroups = new Set();
let favLevel = '';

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
  return d.toLocaleDateString('it-IT', { day: 'numeric', month: 'long', year: 'numeric' });
}
const when = t => day(t) === 'Oggi' ? 'oggi alle ' + clock(t) : day(t) === 'Ieri' ? 'ieri alle ' + clock(t) : 'il ' + day(t) + ' alle ' + clock(t);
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
  $('snack').textContent = text; $('snack').classList.add('on');
  if (undo) $('snack').append(button('text', () => { undo(); $('snack').classList.remove('on'); render(); }, 'Annulla'));
  clearTimeout(snack.t); snack.t = setTimeout(() => $('snack').classList.remove('on'), ms);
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

// ---- Panel: beside the page on wide screens, a window over it on narrow ones.
function openPanel(view, push) {
  if (!push) opener = document.activeElement?.dataset?.key ?? null;
  views = push ? [...views, view] : [view];
  render(); showPanel(); $('panel').scrollTop = 0;
}
function showPanel() {
  const p = $('panel');
  if (!p.open) wide.matches ? p.show() : p.showModal();
  document.body.classList.toggle('side', wide.matches);
}
function back() { views = views.slice(0, -1); render(); $('panel').scrollTop = 0; }
function step(e) {
  if (!e) return;
  views = [...views.slice(0, -1), eventView(e, views.at(-1).list)];
  render(); $('panel').scrollTop = 0;
}
function renderPanel() {
  const v = views.at(-1);
  if (!v) return;
  const body = v.build(v);
  const nav = (name, text, key, fn) => { const b = keyed(button('icon', fn ?? (() => {}), icon(name)), key); b.title = text; b.setAttribute('aria-label', text); b.disabled = !fn; return b; };
  const { older, newer } = v.near ?? {};
  const head = el('div', 'phead', views.length > 1 ? nav('back', 'Indietro', 'p-back', back) : null, el('span', 'grow'),
    v.near ? nav('left', 'Evento precedente', 'p-older', older && (() => step(older))) : null,
    v.near ? nav('right', 'Evento successivo', 'p-newer', newer && (() => step(newer))) : null,
    nav('close', 'Chiudi', 'p-close', () => $('panel').close()));
  $('pbody').replaceChildren(head, ...body.filter(Boolean));
}
$('panel').onclick = e => { if ($('panel').matches(':modal') && outside(e)) $('panel').close(); };
$('panel').onkeydown = e => {
  if (e.key === 'Escape' && !$('panel').matches(':modal')) return $('panel').close();
  const near = views.at(-1)?.near;
  if (near && e.key === 'ArrowLeft') step(near.older);
  if (near && e.key === 'ArrowRight') step(near.newer);
};
$('panel').onclose = () => {
  if ($('panel').open) return;  // reopened in the other mode after a resize
  views = []; document.body.classList.remove('side'); document.body.append($('snack'));
  render(); focusKey(opener);
};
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
const term = (word, text = word) => keyed(button('term', () => openPanel(glossaryView(word), !!views.length), text), 'p-term' + word);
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
      stepMap[ip] = next; store.set('steps', stepMap); renderPanel(); focusKey('p-step' + id);
    };
    return el('li', '', el('label', '', box, el('span', '', text)));
  }));
}
const allEvents = ip => act('all', 'Vedi tutti i suoi eventi', () => {
  only = ip; tab = 'history'; filter = 'Tutti'; limit = 100;
  if ($('panel').matches(':modal')) { opener = 'only'; $('panel').close(); }
  render(); $('view').scrollIntoView();
});

function eventView(e, list) {
  return { e, list, build(v) {
    const e = v.e = data.events.find(x => x.id === v.e.id) ?? v.e;  // gone or changed: keep the last copy
    const evs = v.list(), i = evs.findIndex(x => x.id === e.id);
    v.near = { older: i < 0 ? null : evs[i + 1], newer: i < 0 ? null : evs[i - 1] };
    const dl = el('dl'), share = e.service === 'Condivisione file', show = showPw || v.reveal;
    field(dl, 'Quando', timeEl(e.time), { tech: exact(e.time) });
    field(dl, 'Da', e.source ? keyed(button('term', () => openPanel(deviceView(e.source), true), label(e.source)), 'p-dev') : label(e.source), { copy: e.source, tech: label(e.source).includes(e.source) ? null : e.source });
    const word = e.service.startsWith('Porta ') ? 'porta' : e.service;
    field(dl, 'Servizio', GLOSSARY.some(([w]) => w.toLowerCase() === word.toLowerCase()) ? term(word, e.service) : e.service);
    field(dl, 'Utente provato', e.user, { mono: true, copy: e.user });
    field(dl, 'Computer', e.device, { mono: true, copy: e.device });
    if (e.password != null) field(dl, 'Password provata', el('span', '', show ? e.password || '(vuota)' : '••••••••', ' ', showPw ? null : act('reveal', show ? 'Nascondi' : 'Mostra', () => { v.reveal = !v.reveal; render(); })), { mono: true });
    const program = programName(e.client);
    field(dl, 'Programma usato', program ?? e.client, { tech: program ? e.client : null });
    const mineToo = e.user && !mine(e) && !usesMyName(e);
    return [panelTitle(glyph(e), e.what),
      usesMyName(e) ? el('div', 'warnbox', 'Il nome utente provato è uno dei tuoi. ' + (share ? 'Se è un tuo dispositivo, Windows può averlo inviato da solo.' : 'Chi lo ha scritto potrebbe conoscerti.')) : null,
      dl, el('h3', '', 'Cosa significa'),
      el('p', '', share && e.level === 'alto' ? ADVICE_SHARE : e.service === 'Desktop remoto' && e.level === 'alto' ? ADVICE_RDP : ADVICE[e.level]),
      el('p', 'tech', service(e.service).text),
      el('h3', '', 'Cosa fare'), stepsList(e.source, [e]),
      el('div', 'pactions', e.source ? act('device', 'Scheda del dispositivo', () => openPanel(deviceView(e.source), true)) : null, e.source ? allEvents(e.source) : null,
        mineToo ? act('myname', 'È un mio nome utente', () => { const before = myNames; saveMyNames([...myNames, clean(e.user).slice(0, 60)]); undoable('Aggiunto ai tuoi nomi', () => saveMyNames(before)); }) : null,
        mine(e) ? null : routerLink(), act('words', 'Parole tecniche', () => openPanel(glossaryView(), true)))];
  } };
}
const openEvent = e => openPanel(eventView(e, tab === 'history' ? historyRows : () => ofDevice(e.source)));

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
  const users = tally(evs.filter(e => e.user).map(e => e.user)), words = tally(evs.filter(e => e.password != null).map(e => e.password)), show = showPw || v.reveal;
  const rest = rows => rows.length > 10 ? el('p', 'tech', 'E altri ' + (rows.length - 10) + '.') : null;
  return [users.length ? el('h3', '', 'Nomi utente più provati') : null, users.length ? topList(users, x => x) : null, rest(users),
    words.length ? el('h3', '', 'Password più provate') : null, words.length ? topList(words, x => show ? x || '(vuota)' : '••••••••') : null, rest(words),
    words.length && !showPw ? el('div', 'pactions', act('reveal', show ? 'Nascondi le password' : 'Mostra le password', () => { v.reveal = !v.reveal; render(); })) : null];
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
function deviceView(ip) {
  return { ip, build(v) {
    const evs = ofDevice(ip), own = ip === data.pc, dl = el('dl');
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
    return [panelTitle(typeIcon(ip), label(ip)), el('p', '', summary(evs, ip) + '.'),
      evs.some(usesMyName) ? el('div', 'warnbox', 'Ha provato un nome utente che è tuo.') : null,
      Object.hasOwn(noteMap, ip) ? el('div', 'quote', noteMap[ip]) : null, dl,
      guess && !own && !Object.hasOwn(names, ip) ? el('p', 'tech', 'Dice di chiamarsi «' + guess + '». Il nome lo sceglie lui: può essere falso.') : null,
      el('div', 'pactions', act('name', Object.hasOwn(names, ip) ? 'Cambia nome e tipo' : 'Dai un nome', () => rename(ip)),
        act('note', Object.hasOwn(noteMap, ip) ? 'Cambia nota' : 'Scrivi una nota', () => editNote(ip)),
        own ? null : act('known', known(ip) ? 'Non lo conosco più' : 'Lo conosco', () => toggleKnown(ip)), allEvents(ip),
        act('report', 'Copia riassunto', () => copy(report(ip, ofDevice(ip)), 'Riassunto copiato, senza password')), own ? null : routerLink()),
      el('h3', '', 'Cosa fare'), stepsList(ip, evs), ...mostTried(evs, v)];
  } };
}
function topView() {
  return { build(v) {
    const evs = data.events.filter(e => !mine(e)), any = evs.some(e => e.user || e.password != null);
    return [panelTitle('key', 'Nomi e password più provati'), el('p', '', any ? 'Da tutti gli altri dispositivi, senza le tue prove.' : 'Nessun altro dispositivo ha ancora provato un nome o una password.'),
      ...mostTried(evs, v), el('div', 'pactions', act('mynames', 'I miei nomi utente', editMyNames))];
  } };
}
function glossaryView(word) {
  return { build() {
    const first = GLOSSARY.filter(([w]) => w.toLowerCase() === word?.toLowerCase()), rest = GLOSSARY.filter(x => !first.includes(x));
    return [panelTitle('unknown', 'Parole tecniche'), ...[...first, ...rest].flatMap(([w, text]) => [el('h3', '', w[0].toUpperCase() + w.slice(1)), el('p', '', text)])];
  } };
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
    store.set('names', names); store.set('types', typeMap); $('dialog').close(); render(); snack('Salvato');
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
// Marks the events seen so far of these devices only: the others keep their warning.
function markSeen(ips) {
  const before = { ...seenBy };
  for (const ip of ips) seenBy[ip] = data.events.find(e => e.source === ip).time;
  store.set('seenBy', seenBy); render();
  undoable('Segnato come controllato', () => { seenBy = before; store.set('seenBy', seenBy); });
}

function hero(cls, glyphName, title, text, ...actions) {
  actions = actions.filter(Boolean);
  $('hero').className = 'hero ' + cls;
  $('hero').replaceChildren(icon(glyphName), el('h2', '', title), el('div', '', el('p', '', text), ...actions.filter(a => a.tagName === 'PRE')),
    el('div', 'actions', ...actions.filter(a => a.tagName !== 'PRE')));
}
function summary(events, ip, news) {
  const s = source(ip), auto = !!ip && s.automatic != null && (!news || s.automatic > seenOf(ip));
  const logins = events.filter(e => e.level === 'alto').length;
  if (logins) return count(logins, 'tentativo di accesso', 'tentativi di accesso') + (auto ? ' in modo automatico' : '');
  const probes = events.filter(e => e.level === 'medio').length;
  return probes ? 'Ha controllato le porte ' + count(probes, 'volta', 'volte') + ', senza provare ad accedere' : 'Ha solo aperto la pagina';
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
  const openHot = () => { tab = 'devices'; [...reds, ...yellows].forEach(ip => open.add(ip)); render(); $('view').scrollIntoView({ behavior: 'smooth' }); };
  if (reds.length) {
    const rn = news.filter(e => tones.get(e.source) === 'red'), single = reds.length === 1 ? reds[0] : null;
    const scanNow = single !== null && source(single).scan != null && source(single).scan > seenOf(single);
    return hero('bad', 'alert', single !== null ? label(single) + ' ha provato a entrare' : reds.length + ' dispositivi hanno provato a entrare',
      summary(rn, single, true) + ', l’ultima volta ' + when(rn[0].time) + '. ' + (rn.some(usesMyName) ? 'Tra i nomi provati c’è uno dei tuoi. ' : '') + (scanNow ? 'Ha anche provato molti servizi in pochi secondi. ' : '')
      + (single !== null && known(single) ? 'Lo conosci, ma non dovrebbe provare ad accedere: potrebbe essere infetto.' : 'Controlla se riconosci ' + (single !== null ? 'questo dispositivo.' : 'questi dispositivi.')),
      button('btn filled', openHot, 'Vedi cosa ha fatto'), button('btn text', () => markSeen(reds), 'Ho controllato'));
  }
  if (yellows.length) {
    const yn = news.filter(e => tones.get(e.source) === 'yellow'), single = yellows.length === 1 ? yellows[0] : null;
    return hero('warn', 'door', single !== null ? label(single) + ' ha controllato l’honeypot' : yellows.length + ' dispositivi hanno controllato l’honeypot',
      'Nessuno ha provato ad accedere: ' + (single !== null ? 'ha solo toccato' : 'hanno solo toccato') + ' l’honeypot, l’ultima volta ' + when(yn[0].time) + '.'
      + (yellows.includes(data.router) ? ' ' + ROUTER_NOTE : ''),
      button('btn filled', openHot, 'Vedi cosa ha fatto'), button('btn text', () => markSeen(yellows), 'Ho controllato'),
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

function item(e, withSource) {
  const parts = [e.service];
  if (e.user != null) parts.push('utente «' + (e.user || 'vuoto').slice(0, 60) + '»');
  if (e.password != null && showPw) parts.push('password «' + (e.password || 'vuota').slice(0, 60) + '»');
  const b = button('item ' + e.level + (views.at(-1)?.e?.id === e.id ? ' sel' : ''), () => openEvent(e), el('span', 'dot', icon(glyph(e))),
    el('span', 'main', el('b', '', e.what), withSource ? el('span', 'tag ' + e.level, TAG[e.level]) : null, el('span', '', parts.join(' · ')), withSource ? el('span', '', label(e.source)) : null),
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
      withSource ? el('span', '', label(e.source)) : null),
    el('span', 'end', timeEl(e.time, withSource)), el('span', 'chev', icon('down'))), 'g' + g);
  b.setAttribute('aria-expanded', isOpen);
  if (!isOpen) return [b];
  return [b, el('div', 'sub', ...row.slice(0, 100).map(x => item(x, false)), n > 100 ? el('p', 'empty', 'Altri ' + (n - 100) + ' non sono mostrati.') : null)];
}
function card(ip, es) {
  const expanded = open.has(ip), own = mine(es[0]), news = es.filter(fresh), t = tone(news), s = source(ip);
  const services = [...new Set(es.map(e => e.service))].join(', ');
  const worst = es.some(e => e.level === 'alto') ? 'alto' : es.some(e => e.level === 'medio') ? 'medio' : 'basso';
  const tags = el('span', 'tags', el('span', 'tag ' + worst, TAG[worst]), known(ip) ? el('span', 'tag known', 'Conosciuto') : null,
    es.some(usesMyName) ? el('span', 'tag alto', 'Usa un tuo nome') : null,
    !own && s.automatic != null ? el('span', 'tag alto', 'Attacco automatico') : null, !own && s.scan != null ? el('span', 'tag medio', 'Scansione') : null);
  const head = button('head', () => { expanded ? open.delete(ip) : open.add(ip); render(); },
    el('span', 'dot', icon(typeIcon(ip))),
    el('span', 'main', el('b', '', label(ip)), el('span', '', summary(es, ip)), el('span', '', (label(ip).includes(ip) ? '' : ip + ' · ') + services), tags),
    el('span', 'end', timeEl(es[0].time), el('br'),
      news.length ? el('span', 'badge' + (t === 'red' ? '' : t === 'yellow' ? ' warn' : ' neutral'), count(news.length, 'nuovo', 'nuovi')) : null),
    el('span', 'chev', icon('down')));
  head.setAttribute('aria-expanded', expanded); head.dataset.key = 'd' + ip;
  const out = el('section', 'card' + (t === 'red' ? ' alert' : t === 'yellow' ? ' watch' : '') + (!own && es.some(e => e.level === 'alto') ? ' alto' : ''), head);
  if (expanded) {
    const groups = grouped(es);
    const tools = ip ? el('div', 'tools',
      keyed(button('btn text', () => openPanel(deviceView(ip)), 'Scheda del dispositivo'), 's' + ip),
      keyed(button('btn text', () => rename(ip), Object.hasOwn(names, ip) ? 'Cambia nome' : 'Dai un nome'), 'r' + ip),
      own ? null : keyed(button('btn text', () => toggleKnown(ip), known(ip) ? 'Non lo conosco più' : 'Lo conosco'), 'k' + ip),
      !own && news.length ? keyed(button('btn text', () => markSeen([ip]), 'Ho controllato'), 'c' + ip) : null) : null;
    const notes = [ip && Object.hasOwn(noteMap, ip) ? el('p', 'note', 'Nota: ' + noteMap[ip]) : null, ip && ip === data.router ? el('p', 'note', ROUTER_NOTE) : null,
      !own && s.automatic != null ? el('p', 'note', 'Troppi tentativi e troppo veloci per una persona: è un ', term('attacco automatico'), '.') : null,
      !own && s.scan != null ? el('p', 'note', 'Ha provato molti servizi diversi in meno di un minuto: è una ', term('scansione'), ', cerca un punto debole.') : null];
    out.append(el('div', 'inner', tools, ...notes, ...groups.slice(0, 50).flatMap(g => rowNodes(g, false)),
      groups.length > 50 ? el('p', 'empty', 'Mostro gli ultimi 50 di ' + groups.length + '. Gli altri sono nella cronologia.') : null));
  }
  return out;
}
function devices() {
  const evs = shown();
  const list = [...byDevice(evs)].map(([ip, es]) => ({ ip, es, rank: rankOf(es) }))
    .sort((a, b) => a.rank - b.rank || (a.es[0].time < b.es[0].time ? 1 : -1));
  const out = [switchRow()];
  for (const x of list.filter(x => !mine(x.es[0]))) out.push(card(x.ip, x.es));
  if (!evs.length) out.push(el('p', 'empty', 'Nessuno si è ancora collegato. Quando succede, lo trovi qui.'));
  const own = list.find(x => mine(x.es[0]));
  if (own) out.push(el('div', 'day', 'Le tue prove'), card(own.ip, own.es));
  return out;
}
const inHistory = () => only === null ? shown() : ofDevice(only);
const historyRows = () => inHistory().filter(e => filter === 'Tutti' || (filter === 'Solo accessi' ? e.level === 'alto' : e.service === filter));
function history() {
  const evs = inHistory(), kinds = ['Tutti', 'Solo accessi', ...new Set(evs.map(e => e.service).sort())];
  if (!kinds.includes(filter)) filter = 'Tutti';
  const onlyChip = only === null ? null : keyed(button('chip', () => { only = null; limit = 100; render(); }, 'Solo ' + label(only) + ' ✕'), 'only');
  onlyChip?.setAttribute('aria-pressed', 'true'); onlyChip?.setAttribute('aria-label', 'Togli il filtro: solo ' + label(only));
  const out = [only === null ? switchRow() : null, el('div', 'tools', keyed(button('btn text', () => openPanel(topView()), 'Nomi e password più provati'), 'top'),
    keyed(button('btn text', editMyNames, 'I miei nomi utente'), 'mynames'), keyed(button('btn text', () => openPanel(glossaryView()), 'Parole tecniche'), 'words')),
  el('div', 'chips', onlyChip, ...kinds.map(k => {
    const b = button('chip', () => { filter = k; limit = 100; render(); }, k);
    b.setAttribute('aria-pressed', k === filter); b.dataset.key = 'f' + k;
    return b;
  }))];
  const rows = historyRows();
  if (!rows.length) out.push(el('p', 'empty', 'Nessun evento di questo tipo.'));
  const groups = grouped(rows);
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
  if (groups.length > limit) out.push(keyed(button('btn text', () => { limit += 200; render(); }, 'Mostra altri'), 'more'));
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
function render() {
  const key = document.activeElement?.dataset?.key;
  renderPanel();
  if (load.ok) {  // disconnected: do not cover that message with old data
    renderHero();
    for (const t of ['devices', 'history']) $('tab-' + t).setAttribute('aria-selected', t === tab);
    $('view').setAttribute('aria-labelledby', 'tab-' + tab);
    $('view').replaceChildren(...(tab === 'devices' ? devices() : history()).filter(Boolean));
  }
  // The lists are rebuilt when events arrive: keep keyboard users where they were.
  focusKey(key);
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
  if (hot.length && notify && Notification.permission === 'granted') {
    const [ip, es, t] = hot.find(x => x[2] === 'red') ?? hot[0];
    new Notification(t === 'red' ? 'Qualcuno ha provato a entrare' : 'Qualcuno ha controllato l’honeypot',
      { body: label(ip) + ': ' + summary(es, ip, true), tag: 'honeypot', renotify: true }).onclick = () => window.focus();
  }
}
function setFavicon(level) {
  if (level === favLevel) return;
  favLevel = level;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${FAV[level]}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="${ICONS.shield}"/></svg>`;
  $('favicon').href = 'data:image/svg+xml,' + encodeURIComponent(svg);
}

async function load() {
  let next;
  try { next = await (await fetch('/api/eventi' + location.search)).json(); } catch { next = { state: 'stopped' }; }
  $('demo').hidden = !next.demo;
  const ok = next.state === 'ok', live = next.service === 'active';
  $('state').className = ok && live ? 'ok' : 'bad';
  $('statetext').textContent = ok ? (live ? 'Attivo, aggiornato alle ' + clock(Date.now()) : 'Spento') : 'Non collegato';
  $('content').hidden = !ok;
  const wasOk = load.ok;
  load.ok = ok;
  if (ok) {
    const same = data && wasOk && JSON.stringify(data) === JSON.stringify(next) && load.day === new Date().toDateString();
    // Without Wi-Fi the PC address is unknown: use the last one, or the owner's tests look like an intruder.
    if (next.pc) store.set('pc', next.pc); else next.pc = store.get('pc', null);
    data = next;
    if (document.visibilityState === 'visible' && data.events.length) store.set('visit', data.events[0].time);
    if (notified === null) notified = data.events.length ? data.events[0].time : '';
    if (!same) { render(); alertUser(); } else refreshTimes();
  } else {
    setFavicon('off');
    if (load.last !== next.state) {
      document.title = 'Honeypot';
      if (next.state === 'denied') {
        hero('', 'key', 'Manca un’autorizzazione', 'Serve una volta sola. Lancia questo comando in PowerShell e inserisci la password della scheda: la pagina si aggiorna da sola.', el('pre', '', authorize(next)),
          button('btn filled', async () => { await navigator.clipboard.writeText(authorize(next)); snack('Comando copiato'); }, 'Copia comando'));
      } else if (next.state === 'stopped') hero('bad', 'alert', 'Il pannello è chiuso', 'Riapri avvia.cmd nella cartella pannello.');
      else if (next.state === 'no-adb') hero('bad', 'usb', 'Manca adb', 'È il programma che parla con la scheda via USB. Lo installi con Arduino App Lab.');
      else hero('', 'usb', 'Collega la scheda', 'Attacca il cavo USB e aspetta circa un minuto: la pagina riprova da sola.');
    }
  }
  load.last = next.state; load.day = new Date().toDateString();
  setTimeout(load, 5000);
}

for (const t of ['devices', 'history']) $('tab-' + t).onclick = () => { tab = t; render(); };
document.querySelector('.tabs').onkeydown = e => {
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
  tab = tab === 'devices' ? 'history' : 'devices'; render(); $('tab-' + tab).focus();
};
$('eye').onclick = () => { showPw = !showPw; toggles(); render(); snack(showPw ? 'Password visibili' : 'Password nascoste'); };
$('bell').onclick = async () => {
  if (!notify && await Notification.requestPermission() !== 'granted') return snack('Il browser non permette gli avvisi per questa pagina');
  notify = !notify; store.set('notify', notify); toggles();
  snack(notify ? 'Ti avviso finché questa pagina resta aperta' : 'Avvisi disattivati');
};
addEventListener('scroll', () => $('bar').classList.toggle('scrolled', scrollY > 0), { passive: true });
toggles(); hero('', 'shield', 'Leggo gli eventi…', 'Un momento.'); load();
