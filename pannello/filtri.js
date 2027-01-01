// Quick and saved filters of the history, and the searched words in evidence.
const filtriQuick = [
  ['Tentativi di oggi', { level: 'alto', period: '1' }],
  ['Ultimi 7 giorni, senza di me', { ip: 'altri', period: '7' }],
  ['Solo Desktop remoto', { service: 'Desktop remoto' }],
];
const filtriKey = f => JSON.stringify(Object.keys(NO_FILTER).map(k => f?.[k] ?? NO_FILTER[k]));
// Keeps only the valid parts of a filter read from the store.
function filtriClean(f) {
  const out = { ...NO_FILTER };
  for (const k of ['q', 'ip']) if (typeof f?.[k] === 'string') out[k] = f[k].slice(0, 100);
  if (f?.service === '' || Object.hasOwn(SERVICES, f?.service)) out.service = f.service;
  if (['', '1', '7', '30'].includes(f?.period)) out.period = f.period;
  if (['', 'alto', 'medio', 'basso'].includes(f?.level)) out.level = f.level;
  if (typeof f?.day === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(f.day)) out.day = f.day;
  if (Number.isInteger(f?.dow) && Number.isInteger(f?.hour) && f.dow >= 0 && f.dow <= 6 && f.hour >= 0 && f.hour <= 23) {
    out.dow = f.dow;
    out.hour = f.hour;
  }
  return out;
}
function filtriSaved() {
  const list = store.get('savedFilters', []);
  return Array.isArray(list) ? list.filter(x => x && typeof x.name === 'string' && x.f && typeof x.f === 'object').map(x => ({ name: clean(x.name).slice(0, 30), f: filtriClean(x.f) })).filter(x => x.name).slice(0, 12) : [];
}
function filtriSearches() {
  const list = store.get('searches', []);
  return Array.isArray(list) ? list.filter(s => typeof s === 'string').map(s => clean(s).slice(0, 100)).filter(Boolean).slice(0, 8) : [];
}
const filtriText = f => [f.q && '«' + f.q + '»', PERIODS[f.period], f.ip && ipName(f.ip), LEVELS[f.level], f.service, f.day && longDay(f.day),
  f.hour !== null && DAYS[f.dow] + ', ore ' + f.hour + '-' + (f.hour + 1)].filter(Boolean).join(' · ');
// Applies a filter, or goes back to no filter when it is already the current one.
const filtriToggle = f => go({ f: filtriKey(nav.f) === filtriKey(f) ? NO_FILTER : f });
function filtriFill() {
  const dl = $('qlist'), list = filtriSearches(), sig = JSON.stringify(list);
  if (!dl || dl.dataset.sig === sig) return;
  dl.dataset.sig = sig;
  dl.replaceChildren(...list.map(s => { const o = el('option'); o.value = s; return o; }));
}
let filtriHooked = false;
// Created once: the suggestions list, and the search remembered when the user leaves the field with results.
function filtriHook() {
  if (filtriHooked) return;
  filtriHooked = true;
  const dl = el('datalist');
  dl.id = 'qlist';
  document.body.append(dl);
  $('q').setAttribute('list', 'qlist');
  $('q').addEventListener('change', () => {
    const word = clean(nav.f.q).slice(0, 100);
    if (!word || !data || !historyRows().length) return;
    store.set('searches', [word, ...filtriSearches().filter(s => s.toLowerCase() !== word.toLowerCase())].slice(0, 8));
    filtriFill();
  });
}
function filtriChip(key, text, f, use) {
  const b = keyed(button('chip', use, text), key);
  b.setAttribute('aria-pressed', String(filtriKey(f) === filtriKey(nav.f)));
  return b;
}
function filterBar() {
  filtriHook();
  filtriFill();
  const saved = filtriSaved(), now = filtriKey(nav.f);
  const box = el('div', 'chips filterbar');
  box.setAttribute('role', 'group');
  box.setAttribute('aria-label', 'Filtri rapidi e salvati');
  box.append(
    ...filtriQuick.map(([text, change], i) => filtriChip('fq' + i, text, { ...NO_FILTER, ...change }, () => filtriToggle({ ...NO_FILTER, ...change }))),
    ...saved.map((s, i) => filtriChip('fs' + i, s.name, s.f, () => { const cur = filtriSaved()[i]; if (cur) filtriToggle(cur.f); })),
  );
  if (now !== filtriKey(NO_FILTER) && !saved.some(s => filtriKey(s.f) === now)) box.append(keyed(button('btn text', filtriSaveDialog, 'Salva questi filtri'), 'fsave'));
  box.append(keyed(button('btn text', filtriManage, 'Gestisci filtri salvati'), 'fmanage'));
  return [box];
}
function filtriSaveDialog() {
  const input = textInput('', 'Per esempio: Tentativi di oggi', 'Nome del filtro', 30);
  form('Salva questi filtri', 'Scegli un nome breve, così li ritrovi tra i filtri rapidi.', input, () => {
    const name = clean(input.value).slice(0, 30);
    if (!name) { input.focus(); return; }
    const next = filtriSaved().filter(s => s.name !== name);
    $('dialog').close();
    if (next.length >= 12) { snack('Hai già 12 filtri salvati: togline uno per aggiungere questo.'); return; }
    store.set('savedFilters', [...next, { name, f: filtriClean(nav.f) }]);
    render();
    snack('Filtro salvato: ' + name);
  });
}
function filtriManage() {
  const saved = filtriSaved(), searches = filtriSearches();
  const rows = saved.map((s, i) => el('div', 'setting',
    el('div', '', el('b', '', s.name), el('span', '', filtriText(s.f) || 'Tutti gli eventi')),
    el('div', 'pactions', button('btn text', () => filtriRename(i), 'Rinomina'), button('btn text', () => filtriRemove(i), 'Togli'))));
  const clear = button('btn text', filtriClearSearches, 'Cancella le ricerche recenti');
  clear.disabled = !searches.length;
  show(el('h2', '', 'Filtri salvati'),
    el('p', '', saved.length ? 'Puoi rinominarli o toglierli. Un clic li applica.' : 'Non hai ancora salvato nessun filtro.'),
    ...rows,
    el('p', '', searches.length ? 'Ricerche recenti: ' + searches.join(', ') + '.' : 'Nessuna ricerca recente.'),
    el('div', 'foot', clear, button('btn text', () => $('dialog').close(), 'Chiudi')));
}
function filtriRename(i) {
  const cur = filtriSaved()[i];
  if (!cur) return;
  const input = textInput(cur.name, 'Per esempio: Tentativi di oggi', 'Nome del filtro', 30);
  form('Rinomina il filtro', 'Scegli un nuovo nome.', input, () => {
    const name = clean(input.value).slice(0, 30);
    if (!name) { input.focus(); return; }
    store.set('savedFilters', filtriSaved().map((s, j) => j === i ? { ...s, name } : s));
    render();
    filtriManage();
  });
}
function filtriRemove(i) {
  const list = filtriSaved(), gone = list[i];
  if (!gone) return;
  store.set('savedFilters', list.filter((_, j) => j !== i));
  $('dialog').close();
  render();
  undoable('Filtro tolto: ' + gone.name, () => store.set('savedFilters', list));
}
function filtriClearSearches() {
  const old = filtriSearches();
  store.set('searches', []);
  filtriFill();
  $('dialog').close();
  undoable('Ricerche recenti cancellate.', () => store.set('searches', old));
}
// One letter for each letter of the text, without accents and in lower case; pos[k] is its place in the text.
function filtriFold(text) {
  let out = '';
  const pos = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i].normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
    for (let k = 0; k < c.length; k++) { out += c[k]; pos.push(i); }
  }
  return { out, pos };
}
// Text as an array of strings and <mark> nodes.
function highlight(text) {
  const words = nav.tab === 'history' && nav.f.q ? plain(nav.f.q).split(/\s+/).filter(Boolean) : [];
  if (!words.length || typeof text !== 'string') return [text];
  const low = plain(text);
  if (!words.some(w => low.includes(w))) return [text];
  const { out, pos } = filtriFold(text), hits = [];
  for (const w of words) for (let at = out.indexOf(w); at !== -1; at = out.indexOf(w, at + w.length)) hits.push([pos[at], pos[at + w.length - 1] + 1]);
  hits.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [s, e] of hits) {
    const top = merged.at(-1);
    if (top && s <= top[1]) top[1] = Math.max(top[1], e); else merged.push([s, e]);
  }
  const parts = [];
  let last = 0;
  for (const [s, e] of merged) {
    if (s > last) parts.push(text.slice(last, s));
    parts.push(el('mark', '', text.slice(s, e)));
    last = e;
  }
  if (last < text.length) parts.push(text.slice(last));
  return parts;
}
