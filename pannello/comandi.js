// Search box for every action (Ctrl+K): pages, settings, filters and devices.
const PALETTE_MAX = 12, PALETTE_RECENT = 5;
// hay: the words to match, already plain(). fixed: a built-in action, the only kind kept in the recent list.
const paletteCmd = (id, text, run, hay = '', fixed = true) => ({ id, text, run, fixed, hay: plain(text + ' ' + hay) });

function paletteFixed() {
  // On a narrow screen the open panel covers the page: close it, or nothing seems to happen.
  const to = (tab, f) => () => go({ tab, ...(f ? { f: { ...NO_FILTER, ...f } } : {}), ...($('panel').matches(':modal') ? { views: [] } : {}) });
  const view = type => () => openPanel({ type });
  return [
    paletteCmd('tab-devices', 'Vai a Dispositivi', to('devices'), 'pagina sezione'),
    paletteCmd('tab-history', 'Vai a Cronologia', to('history'), 'pagina sezione eventi'),
    paletteCmd('tab-summary', 'Vai a Riepilogo', to('summary'), 'pagina sezione grafici'),
    paletteCmd('settings', 'Apri le impostazioni', view('settings'), 'preferenze'),
    paletteCmd('status', 'Mostra lo stato', view('status'), 'connessione'),
    paletteCmd('table', 'Apri la tabella dei dispositivi', view('table'), 'elenco'),
    paletteCmd('report', 'Prepara un rapporto', view('report'), 'stampa salva'),
    paletteCmd('faq', 'Domande frequenti', view('faq'), 'aiuto'),
    paletteCmd('wizard', 'Cosa fare se è rosso', view('wizard'), 'aiuto allarme'),
    paletteCmd('practice', 'Prova l’honeypot', view('practice'), 'aiuto test'),
    paletteCmd('news', 'Novità del pannello', view('news'), 'aiuto'),
    paletteCmd('shortcuts', 'Scorciatoie da tastiera', view('shortcuts'), 'tasti aiuto'),
    paletteCmd('glossary', 'Parole tecniche', view('glossary'), 'aiuto significato'),
    paletteCmd('top', 'Nomi e password più provati', view('top'), 'classifica'),
    paletteCmd('csv', 'Esporta per Excel', () => exportCsv(), 'csv file salva'),
    paletteCmd('print', 'Stampa', () => window.print(), 'stampa'),
    paletteCmd('mine', hideMine ? 'Mostra le mie prove' : 'Nascondi le mie prove', () => { hideMine = !hideMine; store.set('hideMine', hideMine); render(); }, 'test prove propri'),
    ...Object.entries(LIGHTS).map(([v, text]) => paletteCmd('theme-' + v, 'Tema: ' + text, () => setPref('theme', v), 'colore aspetto')),
    ...Object.keys(SERVICES).map((name, i) => paletteCmd('service-' + i, 'Mostra solo ' + name, to('history', { service: name }), 'servizio filtro')),
    ...Object.entries(LEVELS).map(([level, text]) => paletteCmd('level-' + level, 'Mostra solo ' + text.toLowerCase(), to('history', { level }), 'gravità filtro')),
  ];
}

// Every device in the data, each one opens its card. Only text is written: labels come from attackers or the owner.
function paletteDevices() {
  const ips = new Set([data.pc, data.router, ...Object.keys(data.sources ?? {}), ...data.events.map(e => e.source)].filter(Boolean));
  return [...ips].map(ip => ({ ...paletteCmd('ip-' + ip, label(ip), () => openPanel({ type: 'device', ip }), ip, false), sub: ip }));
}

function openPalette() {
  const all = [...paletteFixed(), ...paletteDevices()];
  const input = textInput('', 'Per esempio: cronologia, Desktop remoto, Telefono', 'Cerca un’azione', 80);
  input.autocomplete = 'off'; input.setAttribute('role', 'combobox'); input.setAttribute('aria-autocomplete', 'list');
  input.setAttribute('aria-expanded', 'true'); input.setAttribute('aria-controls', 'palette-list');
  const list = el('div', 'card palist'), status = el('p', 'note');
  list.id = 'palette-list'; list.setAttribute('role', 'listbox'); list.setAttribute('aria-label', 'Azioni trovate');
  status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
  let shown = [], active = -1;

  const paint = () => {
    [...list.children].forEach((o, i) => { o.setAttribute('aria-selected', String(i === active)); o.classList.toggle('on', i === active); });
    if (active >= 0) { input.setAttribute('aria-activedescendant', 'palette-' + active); list.children[active].scrollIntoView({ block: 'nearest' }); }
    else input.removeAttribute('aria-activedescendant');
  };
  // Close first: the action may open a window of its own.
  const run = c => {
    if (c.fixed) store.set('recentCommands', [c.id, ...recentIds().filter(id => id !== c.id)].slice(0, PALETTE_RECENT));
    $('dialog').close(); c.run();
  };
  const recentIds = () => { const ids = store.get('recentCommands', []); return Array.isArray(ids) ? ids : []; };
  const draw = () => {
    const words = plain(input.value).split(/\s+/).filter(Boolean);
    let found;
    if (words.length) found = all.filter(c => words.every(w => c.hay.includes(w)));
    else {  // empty: the last fixed actions used come first
      const recent = recentIds().map(id => all.find(c => c.fixed && c.id === id)).filter(Boolean).slice(0, PALETTE_RECENT);
      found = [...new Set([...recent, ...all])];
    }
    shown = found.slice(0, PALETTE_MAX); active = shown.length ? 0 : -1;
    list.replaceChildren(...shown.map((c, i) => {
      const o = el('div', 'palopt', el('span', '', c.text), c.sub ? el('small', 'tech', c.sub) : null);
      o.id = 'palette-' + i; o.setAttribute('role', 'option');
      o.onclick = () => run(c);
      o.onmouseenter = () => { active = i; paint(); };
      return o;
    }));
    status.textContent = !shown.length ? 'Nessun risultato' : found.length > PALETTE_MAX ? 'Mostrati i primi ' + PALETTE_MAX + ' di ' + found.length : count(found.length, 'risultato', 'risultati');
    paint();
  };
  input.oninput = draw;
  input.onkeydown = e => {
    const n = shown.length;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); if (n) { active = (active + (e.key === 'ArrowDown' ? 1 : n - 1)) % n; paint(); } }
    else if (e.key === 'Home' || e.key === 'End') { e.preventDefault(); if (n) { active = e.key === 'Home' ? 0 : n - 1; paint(); } }
    else if (e.key === 'Enter') { e.preventDefault(); if (active >= 0) run(shown[active]); }
  };
  show(el('h2', '', 'Cerca un’azione'), el('p', '', 'Scrivi una parola, poi usa le frecce e Invio. Esc chiude.'), input, list, status);
  draw();
  input.focus();
}
