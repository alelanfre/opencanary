// Settings, status, alerts and first visit. Loaded before app.js: nothing here runs until app.js calls it.
let theme = 'auto', density = 'comoda', alertLevel = 'red', sound = false, audio = null, textsize = 'normale';
const LIGHTS = { auto: 'Come Windows', light: 'Chiaro', dark: 'Scuro' };
const DENSITIES = { comoda: 'Comoda', compatta: 'Compatta' };
const ALERTS = { red: 'Solo il rosso', all: 'Rosso e giallo' };
const TEXTSIZES = { normale: 'Normale', grande: 'Grande' };

function applyPrefs() {
  const pick = (key, all, base) => { const v = store.get(key, base); return Object.hasOwn(all, v) ? v : base; };
  theme = pick('theme', LIGHTS, 'auto'); density = pick('density', DENSITIES, 'comoda'); alertLevel = pick('alertLevel', ALERTS, 'red');
  textsize = pick('textsize', TEXTSIZES, 'normale'); sound = store.get('sound', false) === true;
  document.documentElement.dataset.theme = theme; document.documentElement.dataset.density = density; document.documentElement.dataset.text = textsize;
}
const setPref = (key, value) => { store.set(key, value); applyPrefs(); render(); };

// Two short notes, made here: there is no sound file to load.
function beep() {
  try {
    audio ??= new AudioContext(); audio.resume();
    [660, 880].forEach((hz, i) => {
      const o = audio.createOscillator(), g = audio.createGain(), at = audio.currentTime + i * 0.18;
      o.frequency.value = hz; o.connect(g).connect(audio.destination);
      g.gain.setValueAtTime(0.15, at); g.gain.exponentialRampToValueAtTime(0.001, at + 0.17);
      o.start(at); o.stop(at + 0.18);
    });
  } catch { /* no audio device: the alert is still on the page */ }
}

const settingRow = (title, text, ...controls) => el('div', 'setting', el('div', '', el('b', '', title), el('span', '', text)), ...controls);
function choices(key, all, now, name) {
  const seg = el('div', 'seg', ...Object.entries(all).map(([v, text]) => {
    const b = keyed(button('', () => setPref(key, v), text), 'p-' + key + v);
    b.setAttribute('aria-pressed', v === now);
    return b;
  }));
  seg.setAttribute('role', 'group'); seg.setAttribute('aria-label', name);
  return seg;
}
function toggleSwitch(key, on, name, fn) {
  const b = keyed(button('switch', fn, el('i')), key);
  b.setAttribute('role', 'switch'); b.setAttribute('aria-checked', on); b.setAttribute('aria-label', name);
  return b;
}
const permission = () => 'Notification' in window ? Notification.permission : 'denied';

// Quiet hours: {from, to} in whole hours 0-23. The range may cross midnight.
function quietClean(q) {
  const hour = h => Number.isInteger(h) && h >= 0 && h <= 23;
  return q && typeof q === 'object' && hour(q.from) && hour(q.to) && q.from !== q.to ? { from: q.from, to: q.to } : null;
}
function quietNow(quiet, date) {
  const q = quietClean(quiet), h = date.getHours();
  if (!q) return false;
  return q.from < q.to ? h >= q.from && h < q.to : h >= q.from || h < q.to;
}
const pausedNow = () => Number(store.get('pausedUntil', 0)) > Date.now();
const hourText = h => String(h).padStart(2, '0') + ':00';

function settingsView() {
  const ips = Object.keys(knownMap);
  return [panelTitle('gear', 'Impostazioni'),
    el('h3', '', 'Aspetto'),
    settingRow('Tema', 'Chiaro, scuro o quello scelto in Windows.', choices('theme', LIGHTS, theme, 'Tema')),
    settingRow('Righe', 'Compatta mostra più eventi insieme.', choices('density', DENSITIES, density, 'Righe')),
    settingRow('Testo', 'Grande aiuta a leggere da lontano.', choices('textsize', TEXTSIZES, textsize, 'Testo')),
    el('h3', '', 'Avvisi'),
    settingRow('Avvisi del browser', 'Funzionano finché questa pagina resta aperta.', toggleSwitch('p-notify', notify, 'Avvisi del browser', () => $('bell').onclick())),
    settingRow('Quando avvisare', 'Il giallo è uno sconosciuto che ha solo controllato le porte.', choices('alertLevel', ALERTS, alertLevel, 'Quando avvisare')),
    settingRow('Suono per il rosso', 'Dopo aver ricaricato la pagina, il browser può tenerlo muto fino al primo clic.', toggleSwitch('p-sound', sound, 'Suono per il rosso', () => { setPref('sound', !sound); if (sound) beep(); })),
    settingRow('Ore silenziose', (() => { const q = quietClean(store.get('quiet', null)); return q ? 'Dalle ' + hourText(q.from) + ' alle ' + hourText(q.to) + ': niente suono né avvisi del browser.' : 'Di notte niente suono né avvisi del browser, se lo attivi.'; })(),
      toggleSwitch('p-quiethours', quietClean(store.get('quiet', null)) !== null, 'Ore silenziose', () => quietClean(store.get('quiet', null)) ? setPref('quiet', null) : openQuietDialog()),
      act('quietset', 'Scegli le ore', openQuietDialog)),
    settingRow('Silenzio per un’ora', pausedNow() ? 'Avvisi fermi fino alle ' + clock(Number(store.get('pausedUntil', 0))) + '.' : 'Ferma suoni e avvisi del browser per un’ora.',
      pausedNow() ? act('unpause', 'Riattiva gli avvisi', () => setPref('pausedUntil', 0)) : act('pause', 'Silenzia per un’ora', () => setPref('pausedUntil', Date.now() + 3600000))),
    el('div', 'pactions', act('testalert', 'Prova l’avviso', testAlert), act('testsound', 'Prova il suono', beep), act('unblock', 'Non arrivano?', () => openPanel({ type: 'alerts' }, true))),
    el('h3', '', 'Dispositivi conosciuti'),
    ...(ips.length ? ips.map(ip => settingRow(label(ip), ip, act('forget' + ip, 'Togli', () => toggleKnown(ip)))) : [el('p', '', 'Nessuno, per ora. Premi «Lo conosco» su un dispositivo per aggiungerlo.')]),
    el('div', 'pactions', act('mynames', 'I miei nomi utente', editMyNames)),
    el('h3', '', 'Copia di sicurezza'),
    el('p', '', 'Salva in un file nomi, note, dispositivi conosciuti, filtri salvati e impostazioni. Il file non contiene eventi né password provate.'),
    el('div', 'pactions', act('backup', 'Salva in un file', saveBackup), act('restore', 'Ripristina da un file', pickBackup)),
    el('h3', '', 'Cancella i dati'),
    el('p', '', 'Toglie nomi, note, dispositivi conosciuti, filtri e impostazioni da questo browser. Gli eventi restano.'),
    el('div', 'pactions', act('clear', 'Cancella i miei dati', clearData)),
    el('h3', '', 'Aiuto'),
    el('div', 'pactions', act('faq', 'Domande frequenti', () => openPanel({ type: 'faq' }, true)), act('wizard', 'Cosa fare se è rosso', () => openPanel({ type: 'wizard' }, true)), act('practice', 'Prova l’honeypot', () => openPanel({ type: 'practice' }, true)), act('news', 'Novità del pannello', () => openPanel({ type: 'news' }, true)),
      act('tour', 'Rivedi l’introduzione', () => tour(0)), act('keys', 'Scorciatoie da tastiera', () => openPanel({ type: 'shortcuts' }, true)), act('words', 'Parole tecniche', () => openPanel({ type: 'glossary' }, true)))];
}

const lastRead = () => load.time ? clock(load.time) + ', ' + ago(new Date(load.time).toISOString()) : 'mai';
function statusView() {
  const dl = el('dl'), read = el('span', '', lastRead()), first = data.events.at(-1);
  read.id = 'lastread';
  field(dl, 'Scheda', load.ok ? 'Collegata' : 'Non collegata');
  field(dl, 'Honeypot', !load.ok ? 'Non lo so finché la scheda non risponde' : data.service === 'active' ? 'Attivo' : 'Spento');
  if (load.ok && data.via) field(dl, 'Collegamento', data.via === 'wifi' ? 'Wi-Fi' : 'Cavo USB');
  field(dl, 'Ultima lettura riuscita', read);
  field(dl, 'Eventi nel registro', String(data.events.length));
  if (first) field(dl, 'Primo evento', timeEl(first.time), { tech: exact(first.time) });
  if (data.full) field(dl, 'Registro', 'Molto lungo: gli eventi più vecchi possono non comparire');
  if (data.ahead) field(dl, 'Orologio della scheda', 'Segna un’ora futura: gli orari degli eventi possono essere sbagliati');
  if (data.pc) field(dl, 'Indirizzo di questo PC', data.pc, { mono: true });
  return [panelTitle('usb', 'Stato della scheda'), dl, el('div', 'pactions', act('retry', 'Leggi adesso', () => { snack('Cerco la scheda…'); load(); }))];
}
function shortcutsView() {
  return [panelTitle('list', 'Scorciatoie da tastiera'), el('dl', '', ...SHORTCUTS.flatMap(([k, text]) => [el('dt', '', k), el('dd', '', text)]))];
}
function alertsView() {
  const p = permission();
  return [panelTitle('belloff', 'Se gli avvisi non arrivano'),
    el('p', '', p === 'denied' ? 'Il browser sta bloccando gli avvisi di questa pagina. Per riattivarli:' : p === 'granted' ? 'Il browser permette gli avvisi. Se non li vedi, controlla questi punti:' : 'Il browser non ha ancora il tuo permesso. Accendi la campanella e scegli Consenti. Se non te lo chiede:'),
    el('ol', 'guide', ...UNBLOCK.map(x => el('li', '', x))), el('div', 'pactions', act('testalert', 'Prova l’avviso', testAlert))];
}
// True while the owner asked for silence: quiet hours or a paused hour.
function alertsPaused() { return pausedNow() || quietNow(store.get('quiet', null), new Date()); }
function openQuietDialog() {
  const q = quietClean(store.get('quiet', null)) ?? { from: 22, to: 7 };
  const select = (now, name) => {
    const s = el('select');
    for (let i = 0; i < 24; i++) { const o = el('option', '', hourText(i)); o.value = i; o.selected = i === now; s.append(o); }
    s.setAttribute('aria-label', name); return s;
  };
  const from = select(q.from, 'Dalle'), to = select(q.to, 'Alle');
  form('Scegli le ore', 'Dentro questo intervallo niente suono né avvisi del browser. La pagina continua a mostrare tutto.', el('p', '', 'Dalle ', from, ' alle ', to), () => {
    const next = quietClean({ from: Number(from.value), to: Number(to.value) });
    if (!next) return snack('Scegli due ore diverse', 4000);
    $('dialog').close(); setPref('quiet', next); snack('Ore silenziose salvate');
  });
}
async function testAlert() {
  if (!('Notification' in window) || await Notification.requestPermission() !== 'granted') return openPanel({ type: 'alerts' }, true);
  const n = new Notification('Prova riuscita', { body: 'Gli avvisi dell’honeypot arrivano così.', tag: 'honeypot-prova', renotify: true });
  n.onclick = () => window.focus();
  snack('Avviso di prova inviato: dovresti vederlo in basso a destra', 6000);
}

// ---- Backup: only the owner's notes and choices, never events.
const BACKUP = () => ({ honeypot: 1, names, notes: noteMap, types: typeMap, known: knownMap, mynames: myNames, hideMine, theme, density, alertLevel, sound,
  textsize, quiet: quietClean(store.get('quiet', null)), barDays: store.get('barDays', 14), savedFilters: store.get('savedFilters', []), pins: typeof pinMap === 'undefined' ? {} : pinMap });
// Filter values as the history filters store them: unknown or damaged keys fall back to NO_FILTER.
function filterClean(f) {
  const ok = (k, v) => k === 'dow' || k === 'hour' ? v === null || Number.isInteger(v) && v >= 0 && v <= (k === 'hour' ? 23 : 6) : typeof v === 'string' && v.length <= 100;
  return Object.fromEntries(Object.keys(NO_FILTER).map(k => [k, ok(k, f?.[k]) ? f[k] : NO_FILTER[k]]));
}
function saveBackup() {
  saveFile('honeypot-impostazioni-' + dayKey(new Date().toISOString()) + '.json', 'application/json', JSON.stringify(BACKUP(), null, 2));
  snack('Copia salvata nei download');
}
// Keeps only what has the expected shape: the file may have been edited or be another one.
function readBackup(text) {
  const raw = JSON.parse(text);
  if (raw?.honeypot !== 1) throw new Error('not a backup');
  const map = (o, ok, change = v => v) => Object.fromEntries(Object.entries(o && typeof o === 'object' && !Array.isArray(o) ? o : {})
    .filter(([ip, v]) => /^[0-9a-f.:]{2,45}$/i.test(ip) && ok(v)).slice(0, 1000).map(([ip, v]) => [ip, change(v)]));
  const text1 = v => typeof v === 'string' && v.trim() !== '', one = (all, v, base) => typeof v === 'string' && Object.hasOwn(all, v) ? v : base;
  const list = v => Array.isArray(v) ? v : [];
  return { names: map(raw.names, text1, v => clean(v).slice(0, 40)), notes: map(raw.notes, text1, v => v.slice(0, 500)),
    types: map(raw.types, v => typeof v === 'string' && Object.hasOwn(TYPES, v)), known: map(raw.known, v => v === true),
    mynames: list(raw.mynames).filter(text1).slice(0, 50).map(v => clean(v).slice(0, 60)),
    hideMine: raw.hideMine === true, theme: one(LIGHTS, raw.theme, 'auto'), density: one(DENSITIES, raw.density, 'comoda'), alertLevel: one(ALERTS, raw.alertLevel, 'red'), sound: raw.sound === true,
    textsize: one(TEXTSIZES, raw.textsize, 'normale'), quiet: quietClean(raw.quiet), barDays: [7, 14, 30].includes(raw.barDays) ? raw.barDays : 14,
    savedFilters: list(raw.savedFilters).filter(x => x && typeof x === 'object' && text1(x.name)).slice(0, 12).map(x => ({ name: clean(x.name).slice(0, 30), f: filterClean(x.f) })),
    pins: map(raw.pins, v => v === true) };
}
function applyBackup(b) {
  names = b.names; noteMap = b.notes; typeMap = b.types; knownMap = b.known; myNames = b.mynames; hideMine = b.hideMine;
  if (typeof pinMap !== 'undefined') pinMap = b.pins;
  for (const k of ['names', 'notes', 'types', 'known', 'mynames', 'hideMine', 'theme', 'density', 'alertLevel', 'sound', 'textsize', 'quiet', 'barDays', 'savedFilters', 'pins']) store.set(k, b[k]);
  haystack = new WeakMap(); applyPrefs(); render();
}
// Everything this panel keeps, back to the defaults. Events are never stored here.
const emptyBackup = () => ({ names: {}, notes: {}, types: {}, known: {}, mynames: [], hideMine: false, theme: 'auto', density: 'comoda', alertLevel: 'red', sound: false,
  textsize: 'normale', quiet: null, barDays: 14, savedFilters: [], pins: {} });
// What stays out of the backup file but speaks of this home: addresses, times, alerts on or off.
const TRACES = { seen2: '', seenBy: {}, steps: {}, visit: null, pc: null, notify: false, pausedUntil: 0, searches: [], recentCommands: [] };
function setTraces(t) {
  for (const k in t) store.set(k, t[k]);
  seen = t.seen2; seenBy = t.seenBy; stepMap = t.steps; notify = t.notify;
  toggles();
}
function clearData() {
  show(el('h2', '', 'Cancellare i tuoi dati?'),
    el('p', '', 'Vengono tolti da questo browser:'),
    el('ul', '', ...['Nomi dei dispositivi e tipi', 'Note', 'Dispositivi conosciuti', 'I tuoi nomi utente', 'Filtri salvati, ricerche recenti e dispositivi in evidenza', 'Passi spuntati e segni «Ho controllato»: gli avvisi già visti possono ricomparire', 'Impostazioni: tema, righe, testo, avvisi, ore silenziose'].map(x => el('li', '', x))),
    el('p', '', 'Gli eventi del registro non vengono toccati. Subito dopo puoi annullare, per pochi secondi.'),
    el('div', 'foot', button('btn text', saveBackup, 'Salva prima una copia'), button('btn text', () => $('dialog').close(), 'Annulla'), button('btn filled', () => {
      const before = structuredClone(BACKUP()), traces = Object.fromEntries(Object.entries(TRACES).map(([k, d]) => [k, store.get(k, d)]));
      $('dialog').close(); setTraces(structuredClone(TRACES)); applyBackup(emptyBackup());
      undoable('Dati cancellati', () => { setTraces(traces); applyBackup(before); });
    }, 'Cancella')));
}
function pickBackup() {
  const input = el('input');
  input.type = 'file'; input.accept = '.json,application/json';
  input.onchange = async () => {
    let next;
    try { if (input.files[0].size > 2e6) throw new Error('too big'); next = readBackup(await input.files[0].text()); }
    catch { return snack('Questo file non è una copia di sicurezza del pannello', 6000); }
    const k = Object.keys(next.known);
    show(el('h2', '', 'Ripristinare questa copia?'),
      el('p', '', 'Sostituisce nomi, note e impostazioni di adesso. Contiene ' + count(Object.keys(next.names).length, 'nome', 'nomi') + ' e ' + count(Object.keys(next.notes).length, 'nota', 'note') + '.'),
      el('p', '', k.length ? count(k.length, 'dispositivo sarà conosciuto', 'dispositivi saranno conosciuti') + ', con avvisi più tranquilli: ' + k.slice(0, 8).map(ip => (next.names[ip] ? next.names[ip] + ' ' : '') + ip).join(', ') + (k.length > 8 ? '…' : '') + '.' : 'Nessun dispositivo sarà segnato come conosciuto.'),
      el('div', 'foot', button('btn text', () => $('dialog').close(), 'Annulla'), button('btn text', () => {
        const before = structuredClone(BACKUP());
        $('dialog').close(); applyBackup(next); undoable('Copia ripristinata', () => applyBackup(before));
      }, 'Ripristina')));
  };
  input.click();
}

// ---- First visit
function tour(i) {
  const [title, text] = WELCOME[i], end = i === WELCOME.length - 1, done = () => $('dialog').close();
  store.set('guided', true);
  show(el('p', 'tech', 'Passo ' + (i + 1) + ' di ' + WELCOME.length), el('h2', '', title), el('p', '', text),
    el('div', 'foot', end ? null : button('btn text', done, 'Salta'), i ? button('btn text', () => tour(i - 1), 'Indietro') : null, button('btn filled', () => end ? done() : tour(i + 1), end ? 'Ho capito' : 'Avanti')));
  $('dialog').querySelector('.filled').focus();
}
function welcome() { if (!store.get('guided', false) && !$('dialog').open) tour(0); }
