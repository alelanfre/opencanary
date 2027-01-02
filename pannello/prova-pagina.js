// Automatic tests for the panel scripts. Run with: node prova-pagina.js (exit code 0 = all passed).
// The scripts are loaded in index.html order into one vm context with a small fake DOM.
const vm = require('node:vm'), fs = require('node:fs'), path = require('node:path'), assert = require('node:assert');
process.env.TZ = 'Europe/Rome';  // fixed clock for the day and DST tests

const dir = __dirname;
const src = name => fs.readFileSync(path.join(dir, name), 'utf8');
const order = [...src('index.html').matchAll(/<script src="\/([^"]+\.js)"/g)].map(m => m[1]);
const iso = (y, mo, d, h = 12, mi = 0, s = 0) => new Date(y, mo - 1, d, h, mi, s).toISOString();  // local time
const ms = (y, mo, d, h = 12, mi = 0) => new Date(y, mo - 1, d, h, mi).getTime();
const plain = v => JSON.parse(JSON.stringify(v));  // results come from another realm
const utcDay = key => { const [y, m, d] = key.split('-').map(Number); return Date.UTC(y, m - 1, d); };
const dayDiff = (a, b) => (utcDay(b) - utcDay(a)) / 864e5;

// A node with the parts of the DOM the scripts use. Children are kept as given, text included.
function fakeNode(tag = 'div') {
  return {
    tagName: String(tag).toUpperCase(), namespaceURI: null, children: [], dataset: {}, style: {}, attributes: {}, listeners: {},
    className: '', id: '', hidden: false, textContent: '', isConnected: false, open: false, tabIndex: 0,
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    append(...kids) { this.children.push(...kids); },
    replaceChildren(...kids) { this.children = kids; },
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    removeAttribute(k) { delete this.attributes[k]; },
    addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); },
    removeEventListener() {}, focus() {}, blur() {}, remove() {}, click() {}, select() {}, close() {}, showModal() {},
    querySelector() { return null; }, querySelectorAll() { return []; }, matches() { return false; }, closest() { return null; },
    getBoundingClientRect() { return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; },
    scrollIntoView() {}, offsetWidth: 0, offsetHeight: 0,
  };
}
const nodes = new Map();
const document = {
  documentElement: fakeNode('html'), body: fakeNode('body'), title: '',
  createElement: tag => fakeNode(tag),
  createElementNS: (ns, tag) => ({ ...fakeNode(tag), namespaceURI: ns }),
  createTextNode: text => ({ textContent: String(text) }),
  getElementById: id => { if (!nodes.has(id)) nodes.set(id, fakeNode()); return nodes.get(id); },
  querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, removeEventListener() {},
};
const storage = new Map();
const ctx = {
  document, structuredClone, JSON, Math, Intl, Number, String, Object, Array, Set, Map, WeakMap, RegExp, Error, Promise,
  localStorage: { getItem: k => (storage.has(k) ? storage.get(k) : null), setItem: (k, v) => storage.set(k, String(v)), removeItem: k => storage.delete(k) },
  matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {} }),
  IntersectionObserver: class { observe() {} unobserve() {} disconnect() {} },
  addEventListener() {}, removeEventListener() {}, setInterval: () => 0, clearInterval() {}, setTimeout: () => 0, clearTimeout() {},
  requestAnimationFrame: () => 0, cancelAnimationFrame() {}, scrollTo() {}, scrollY: 0,
  fetch: () => new Promise(() => {}),  // never answers: the page's first load stays pending
  history: { state: null, scrollRestoration: 'auto', replaceState() {}, pushState() {} },
  location: { href: 'http://localhost/', pathname: '/', search: '', hash: '' }, navigator: {}, console,
};
ctx.window = ctx;
ctx.self = ctx;
vm.createContext(ctx);
for (const f of order) vm.runInContext(src(f), ctx, { filename: f });

const tests = [];
const test = (name, fn) => tests.push([name, fn]);
const fn = name => ctx[name];  // top-level function declarations are properties of the context

// 181: statistics of the charts
test('dayStats: 14 days, oldest first, today last, across the DST change', () => {
  const now = ms(2026, 3, 29);  // Sunday of the change to summer time
  const events = [
    { time: iso(2026, 3, 29, 0, 30), level: 'alto' },
    { time: iso(2026, 3, 28, 23, 50), level: 'medio' },
    { time: iso(2026, 3, 16, 9), level: 'basso' },
    { time: iso(2026, 3, 15, 23), level: 'basso' },  // before the 14 days
    { time: iso(2026, 3, 20, 10), level: 'sconosciuto' },
    { time: null, level: 'alto' },
  ];
  const days = fn('dayStats')(events, now);
  assert.equal(days.length, 14);
  assert.equal(days.at(-1).key, '2026-03-29');
  assert.equal(days[0].key, '2026-03-16');
  for (let i = 1; i < 14; i++) assert.equal(dayDiff(days[i - 1].key, days[i].key), 1, 'consecutive days at ' + i);
  assert.equal(days.at(-1).alto, 1);
  assert.equal(days.at(-2).medio, 1);
  assert.equal(days[0].basso, 1);
  assert.equal(days.reduce((sum, d) => sum + d.total, 0), 3);
  assert.equal(days.at(-1).date.getHours(), 0, 'midnight of the change day');
});

test('heatStats: 7 rows by 24 hours, Monday first, 30 days only', () => {
  const now = ms(2026, 3, 29);  // Sunday
  const matrix = plain(fn('heatStats')([
    { time: iso(2026, 3, 23, 10, 15) },  // Monday 10:15
    { time: iso(2026, 3, 29, 23, 0) },   // Sunday 23:00
    { time: iso(2026, 2, 27, 10, 0) },   // 30 days before: left out
  ], now));
  assert.equal(matrix.length, 7);
  assert.ok(matrix.every(row => row.length === 24));
  assert.equal(matrix[0][10], 1);
  assert.equal(matrix[6][23], 1);
  assert.equal(matrix.flat().reduce((a, b) => a + b, 0), 2);
});

test('quietDays: whole days since the last failed attempt, null without any', () => {
  const now = ms(2026, 6, 10);
  assert.equal(fn('quietDays')([{ level: 'alto', time: iso(2026, 6, 7) }, { level: 'medio', time: iso(2026, 6, 9) }], now), 3);
  assert.equal(fn('quietDays')([{ level: 'medio', time: iso(2026, 6, 9) }], now), null);
  assert.equal(fn('quietDays')([], now), null);
  assert.equal(fn('quietDays')([{ level: 'alto', time: iso(2026, 6, 11) }], now), 0, 'a future time is not negative');
});

test('weekWords: comparison of the last 7 days with the 7 before', () => {
  const now = ms(2026, 6, 10);
  const old = iso(2026, 5, 1);
  const last = [{ time: iso(2026, 6, 9, 10) }, { time: iso(2026, 6, 4, 9) }];
  assert.equal(fn('weekWords')([...last, { time: iso(2026, 5, 30, 10) }], now, old),
    'Negli ultimi 7 giorni 2 eventi, 1 in più dei 7 giorni prima.');
  assert.equal(fn('weekWords')([...last, { time: iso(2026, 5, 30, 10) }, { time: iso(2026, 5, 31, 10) }, { time: iso(2026, 5, 29, 10) }], now, old),
    'Negli ultimi 7 giorni 2 eventi, 1 in meno dei 7 giorni prima.');
  assert.equal(fn('weekWords')([...last, { time: iso(2026, 5, 30, 10) }, { time: iso(2026, 5, 31, 10) }], now, old),
    'Negli ultimi 7 giorni 2 eventi, come nei 7 giorni prima.');
  assert.equal(fn('weekWords')(last, now, iso(2026, 6, 8)),
    'Negli ultimi 7 giorni 2 eventi. Per il confronto servono due settimane di registro.');
  assert.equal(fn('weekWords')([], now, old), 'Nessun evento nelle ultime due settimane.');
  assert.equal(fn('weekWords')([], now, null), 'Negli ultimi 7 giorni 0 eventi. Per il confronto servono due settimane di registro.');
});

// 182: CSV export
const csvLabel = () => 'Telefono finto';
const baseEvent = { time: iso(2026, 6, 10, 9, 5, 7), source: '192.168.1.20', service: 'SSH', level: 'alto', what: 'Accesso',
  user: 'admin', password: 'segreta', device: 'PC-FINTO', client: 'putty.exe' };
const rowOf = csv => csv.split('\r\n')[1].split(';');

test('csvOf: BOM, CRLF rows, header, every field quoted', () => {
  const csv = fn('csvOf')([baseEvent], csvLabel, false);
  assert.ok(csv.startsWith('\uFEFF"Data e ora";"Indirizzo";"Dispositivo";"Servizio";"Gravità"'));
  assert.ok(csv.endsWith('\r\n'));
  assert.ok(!/[^\r]\n/.test(csv), 'no bare line feed');
  assert.equal(csv.split('\r\n').length, 3);
  assert.ok(rowOf(csv).every(f => f.startsWith('"') && f.endsWith('"')));
});

test('csvOf: time, device name and quotes inside values', () => {
  const row = rowOf(fn('csvOf')([{ ...baseEvent, what: 'dice "ciao"' }], csvLabel, false));
  assert.equal(row[0], '"2026-06-10 09:05:07"');
  assert.equal(row[2], '"Telefono finto"');
  assert.equal(row[5], '"dice ""ciao"""');
  assert.equal(rowOf(fn('csvOf')([{ ...baseEvent, time: 'ieri' }], csvLabel, false))[0], '""');
});

test('csvOf: values that start with a formula character get a quote in front', () => {
  for (const what of ['=HYPERLINK("x")', '  =1+1', '+cmd', '-2', '@SUM', '\t=x']) {
    const cell = rowOf(fn('csvOf')([{ ...baseEvent, what }], csvLabel, false))[5];
    assert.ok(cell.startsWith('"\''), 'protected: ' + JSON.stringify(what) + ' became ' + cell);
  }
  assert.equal(rowOf(fn('csvOf')([{ ...baseEvent, what: 'ok' }], csvLabel, false))[5], '"ok"');
});

test('csvOf: control characters become spaces, so no row breaks', () => {
  const csv = fn('csvOf')([{ ...baseEvent, what: 'riga1\nriga2\u2028x' }], csvLabel, false);
  assert.equal(rowOf(csv)[5], '"riga1 riga2 x"');
  assert.equal(csv.split('\r\n').length, 3);
});

test('csvOf: passwords hidden unless asked, empty when missing', () => {
  const hidden = fn('csvOf')([baseEvent], csvLabel);
  assert.ok(!hidden.includes('segreta'));
  assert.equal(rowOf(hidden)[7], '"(nascosta)"');
  assert.ok(fn('csvOf')([baseEvent], csvLabel, true).includes('"segreta"'));
  assert.equal(rowOf(fn('csvOf')([{ ...baseEvent, password: null }], csvLabel, true))[7], '""');
});

test('csvOf: header only for an empty list', () => {
  const csv = fn('csvOf')([], csvLabel, false);
  assert.equal(csv.split('\r\n').length, 2);
  assert.ok(csv.startsWith('\uFEFF'));
});

// 183: backup file
const goodBackup = {
  honeypot: 1, names: { '192.168.1.20': 'Telefono finto' }, notes: { '192.168.1.20': 'Nota' }, types: { '192.168.1.20': 'tv' },
  known: { '192.168.1.20': true }, mynames: ['Mario Finto'], hideMine: true, theme: 'dark', density: 'compatta', alertLevel: 'all',
  sound: true, textsize: 'grande', quiet: { from: 23, to: 7 }, barDays: 30, savedFilters: [{ name: 'Notti', f: { period: '7', level: 'alto' } }],
  pins: { '192.168.1.20': true },
};

test('readBackup: a valid file is read back', () => {
  const b = plain(fn('readBackup')(JSON.stringify(goodBackup)));
  assert.equal(b.names['192.168.1.20'], 'Telefono finto');
  assert.equal(b.notes['192.168.1.20'], 'Nota');
  assert.equal(b.types['192.168.1.20'], 'tv');
  assert.equal(b.known['192.168.1.20'], true);
  assert.deepEqual(b.mynames, ['Mario Finto']);
  assert.equal(b.theme, 'dark');
  assert.equal(b.barDays, 30);
  assert.deepEqual(b.quiet, { from: 23, to: 7 });
  assert.equal(b.savedFilters[0].name, 'Notti');
  assert.equal(b.savedFilters[0].f.level, 'alto');
  assert.equal(b.pins['192.168.1.20'], true);
});

test('readBackup: a file of another kind is refused', () => {
  assert.throws(() => fn('readBackup')('{"a":1}'), /not a backup/);
  assert.throws(() => fn('readBackup')('null'), /not a backup/);
  assert.throws(() => fn('readBackup')('non è json'), SyntaxError);
});

test('readBackup: damaged fields fall back to the defaults', () => {
  const bad = {
    honeypot: 1, names: { '192.168.1.20': 5, 'non valido!': 'x', '192.168.1.21': '   ' }, types: { '192.168.1.20': 'alieno' },
    known: { '192.168.1.20': 'si' }, mynames: 'x', theme: 'rosso', density: 1, alertLevel: 'mai', barDays: 99,
    quiet: { from: 30, to: 2 }, savedFilters: [null, 5, { name: '' }], pins: { '192.168.1.20': 'si' }, names2: [1],
  };
  const b = plain(fn('readBackup')(JSON.stringify(bad)));
  assert.deepEqual(b.names, {});
  assert.deepEqual(b.types, {});
  assert.deepEqual(b.known, {});
  assert.deepEqual(b.mynames, []);
  assert.equal(b.theme, 'auto');
  assert.equal(b.density, 'comoda');
  assert.equal(b.alertLevel, 'red');
  assert.equal(b.barDays, 14);
  assert.equal(b.quiet, null);
  assert.deepEqual(b.savedFilters, []);
  assert.deepEqual(b.pins, {});
  assert.deepEqual(plain(fn('readBackup')('{"honeypot":1,"names":[1,2]}')).names, {});
});

test('readBackup: "__proto__" keys are dropped and change nothing', () => {
  const text = '{"honeypot":1,"names":{"__proto__":"x","192.168.1.20":"A"},"pins":{"__proto__":true},'
    + '"savedFilters":[{"name":"n","f":{"__proto__":{"polluted":1}}}]}';
  const b = plain(fn('readBackup')(text));
  assert.deepEqual(Object.keys(b.names), ['192.168.1.20']);
  assert.deepEqual(b.pins, {});
  assert.equal(ctx.Object.prototype.polluted, undefined);
  assert.equal(ctx.Object.prototype.x, undefined);
  assert.equal({}.polluted, undefined);
});

test('shareOf: whole percentages always add up to 100', () => {
  const some = (alto, medio, basso) => [['alto', alto], ['medio', medio], ['basso', basso]].flatMap(([level, n]) => Array.from({ length: n }, () => ({ level })));
  for (const n of [[1, 1, 1], [2, 2, 3], [1, 2, 3], [29, 57, 13], [1, 0, 0], [599, 1, 1]]) {
    assert.equal(ctx.shareOf(some(...n)).reduce((sum, s) => sum + s.pct, 0), 100, n.join('/'));
  }
  assert.equal(ctx.shareOf([]), null);
});

// 184: the scripts work together
test('all scripts of index.html parse together with no top-level name declared twice', () => {
  const owners = new Map();
  let all = '';
  for (const f of order) {
    const code = src(f);
    all += code + '\n';
    for (const m of code.matchAll(/^(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)/gm)) {
      owners.set(m[1], [...(owners.get(m[1]) ?? []), f]);
    }
  }
  const twice = [...owners].filter(([, files]) => files.length > 1).map(([name, files]) => name + ' (' + files.join(', ') + ')');
  assert.deepEqual(twice, [], 'declared more than once');
  assert.doesNotThrow(() => new vm.Script(all, { filename: 'all-scripts.js' }));
});

test('summary: only web page events are described as opening the page', () => {
  const say = (...services) => fn('summary')(services.map(service => ({ service, level: 'basso' })), null, false);
  assert.equal(say('Pagina web', 'Pagina web'), 'Ha solo aperto la pagina');
  assert.ok(!say('Pagina web', 'Nomi in rete').includes('pagina'));
});
test('indagine: name lookups alone are not "visits to the fake page"', () => {
  const evs = [{ time: iso(2026, 6, 10, 9, 0), source: '192.168.1.30', service: 'Nome in rete', level: 'basso', what: 'Ha cercato il nome del finto PC' }];
  const score = plain(fn('indagineScore')(evs, {}, false, false));
  assert.ok(!score.reasons.some(r => r.includes('finta pagina')), score.reasons.join(' | '));
  assert.ok(score.reasons.some(r => r.includes('richieste leggere')), score.reasons.join(' | '));
});

test('indagine: an attack tool and a search followed by a login raise the level', () => {
  const evs = [{ time: iso(2026, 6, 10, 9, 0), source: '192.168.1.74', service: 'SSH', level: 'alto', what: 'Ha provato a entrare con una chiave', fingerprint: 'SHA256:x' }];
  const score = plain(fn('indagineScore')(evs, { tool: 'Hydra', path: iso(2026, 6, 10, 9, 0) }, false, false));
  assert.equal(score.level, 'Molto');  // login 2 + tool 2 + path 2
  assert.ok(score.reasons.some(r => r.includes('Hydra')), score.reasons.join(' | '));
});

test('indagine: a known device with only a tool is still scored', () => {
  const evs = [{ time: iso(2026, 6, 10, 9, 0), source: '192.168.1.30', service: 'Porta 135', level: 'medio', what: 'Ha chiesto l’elenco dei servizi' }];
  const score = plain(fn('indagineScore')(evs, { tool: 'Nmap' }, true, false));
  assert.notEqual(score.level, 'Poco');
});

test('adviceOf: the telling events get their own advice, old port 135 knocks do not claim a request', () => {
  const advice = e => fn('adviceOf')({ level: 'medio', service: 'Condivisione file', what: 'Ha cercato una vecchia falla di Windows (SMB1)', ...e });
  assert.match(advice({}), /vecchia versione/);
  assert.match(advice({ what: 'Ha chiesto quali versioni della condivisione file usa il PC e se n’è andato' }), /insolit/);
  assert.match(advice({ what: 'Si è collegato alla condivisione file, senza provare ad accedere' }), /Ha verificato se/);
  assert.match(advice({ service: 'Porta 135', what: 'Ha bussato alla porta 135 (servizi di Windows)' }), /Ha contattato i servizi/);
  assert.match(advice({ level: 'alto', service: 'SSH', what: 'Ha provato a entrare con una chiave', fingerprint: 'SHA256:x', password: null }), /in SSH con una chiave/);
});

test('indagine: a port scan alone is worth a look, once', () => {
  const evs = Array.from({ length: 6 }, () => ({ time: iso(2026, 6, 10, 9, 0), source: '192.168.1.73', service: 'Scansione di porte', level: 'medio', what: 'Ha cercato porte aperte' }));
  for (const some of [evs.slice(0, 1), evs]) {
    const score = plain(fn('indagineScore')(some, { scan: iso(2026, 6, 10, 9, 0) }, false, false));
    assert.equal(score.level, 'Abbastanza');
    assert.match(score.reasons.join(' | '), /porte sono aperte/);
    assert.ok(!score.reasons.some(r => r.includes('nessun controllo')));
  }
});

test('palette: a page or a filter closes the panel only when it covers the page', () => {
  const panel = document.getElementById('panel'), oldGo = ctx.go, oldMatches = panel.matches, calls = [];
  ctx.go = to => calls.push(plain(to));
  try {
    for (const modal of [true, false]) {
      panel.matches = () => modal;
      for (const id of ['tab-history', 'service-0', 'level-alto']) {
        calls.length = 0;
        fn('paletteFixed')().find(c => c.id === id).run();
        assert.equal(calls[0].tab, 'history');
        assert.deepEqual(calls[0].views, modal ? [] : undefined, id);
      }
    }
  } finally { ctx.go = oldGo; panel.matches = oldMatches; }
});

test('clearData: nothing about the home stays, and undo brings it back', () => {
  const ip = '192.168.1.73', kept = { seen2: '2026-06-10', seenBy: { [ip]: '2026-06-10' }, steps: { [ip]: { a: true } }, visit: '2026-06-10', pc: '192.168.1.50', notify: true };
  const old = { show: ctx.show, undoable: ctx.undoable, render: ctx.render };
  let dialog, undo;
  ctx.renderStub = () => {}; ctx.showStub = (...kids) => { dialog = kids; }; ctx.undoStub = (text, back) => { undo = back; };
  storage.clear();
  for (const k in kept) storage.set(k, JSON.stringify(kept[k]));
  try {
    vm.runInContext('render = renderStub; show = showStub; snack = (text, ms, back) => undoStub(text, back); notify = true;', ctx);
    fn('clearData')();
    dialog.at(-1).children.at(-1).onclick();
    assert.ok(![...storage.values()].some(v => v.includes('192.168.')), JSON.stringify([...storage]));
    assert.equal(vm.runInContext('notify', ctx), false);
    undo();
    for (const k in kept) assert.deepEqual(JSON.parse(storage.get(k)), kept[k], k);
    assert.equal(vm.runInContext('notify', ctx), true);
  } finally { ctx.show = old.show; ctx.render = old.render; storage.clear(); }
});

let failed = 0;
for (const [name, body] of tests) {
  try {
    body();
    console.log('ok - ' + name);
  } catch (e) {
    failed++;
    console.log('not ok - ' + name + '\n    ' + String(e.message).split('\n').join('\n    '));
  }
}
console.log(failed ? failed + ' test(s) failed' : 'all ' + tests.length + ' tests passed');
process.exitCode = failed ? 1 : 0;
