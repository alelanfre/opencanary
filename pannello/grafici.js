// Charts and CSV export for the panel.
// Global names: only the functions below.
// Uses at call time from app.js: el, button, keyed, count, store, render.

// Local calendar day as AAAA-MM-GG, or '' when the time cannot be read.
function dayKey(t) {
  if (!t) return '';
  const d = new Date(t);
  if (isNaN(d)) return '';
  const pad = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

// One entry per calendar day, oldest first, ending today. Days without events count as zero.
function dayStats(events, now, n = 14) {
  const levels = ['alto', 'medio', 'basso'];
  const today = new Date(now), days = [], byKey = new Map();
  for (let i = n - 1; i >= 0; i--) {
    // Day arithmetic through the Date constructor keeps local midnight across DST changes.
    const date = new Date(today.getFullYear(), today.getMonth(), today.getDate() - i);
    const s = { key: dayKey(date), date, alto: 0, medio: 0, basso: 0, total: 0 };
    days.push(s);
    byKey.set(s.key, s);
  }
  for (const e of events) {
    const s = byKey.get(dayKey(e.time));
    if (!s || !levels.includes(e.level)) continue;
    s[e.level]++;
    s.total++;
  }
  return days;
}

// Compares the last 7 calendar days with the 7 before. `first` is the ISO time of the oldest event in the log.
function weekWords(events, now, first) {
  const today = new Date(now), y = today.getFullYear(), m = today.getMonth(), d = today.getDate();
  const keysOf = (from, to) => {
    const keys = new Set();
    for (let i = from; i < to; i++) keys.add(dayKey(new Date(y, m, d - i)));
    return keys;
  };
  const last = keysOf(0, 7), before = keysOf(7, 14);
  let cur = 0, prev = 0;
  for (const e of events) {
    const k = dayKey(e.time);
    if (last.has(k)) cur++;
    else if (before.has(k)) prev++;
  }
  const head = 'Negli ultimi 7 giorni ' + count(cur, 'evento', 'eventi');
  const start = new Date(y, m, d - 13), oldest = first ? new Date(first) : null;
  if (!oldest || isNaN(oldest) || oldest > start) return head + '. Per il confronto servono due settimane di registro.';
  if (cur + prev === 0) return 'Nessun evento nelle ultime due settimane.';
  const diff = cur - prev;
  if (diff === 0) return head + ', come nei 7 giorni prima.';
  return head + ', ' + Math.abs(diff) + (diff > 0 ? ' in più' : ' in meno') + ' dei 7 giorni prima.';
}

// 7 rows (Monday = 0) by 24 columns: event counts over the last `days` calendar days, including today.
function heatStats(events, now, days = 30) {
  const today = new Date(now), y = today.getFullYear(), m = today.getMonth(), d = today.getDate();
  const keys = new Set();
  for (let i = 0; i < days; i++) keys.add(dayKey(new Date(y, m, d - i)));
  const matrix = Array.from({ length: 7 }, () => new Array(24).fill(0));
  for (const e of events) {
    if (!keys.has(dayKey(e.time))) continue;
    const t = new Date(e.time);
    matrix[(t.getDay() + 6) % 7][t.getHours()]++;
  }
  return matrix;
}

// Whole days since the last failed access attempt (level 'alto'), or null when the log has none.
function quietDays(events, now) {
  let last = null;
  for (const e of events) {
    if (e.level !== 'alto' || !e.time) continue;
    const t = new Date(e.time).getTime();
    if (!isNaN(t) && (last === null || t > last)) last = t;
  }
  if (last === null) return null;
  return Math.max(0, Math.floor((new Date(now).getTime() - last) / (24 * 3600 * 1000)));
}

// One tooltip shared by the page: shown on hover and focus, gone when its target is.
function tipOn(node, text) {
  const hide = () => document.querySelector('.tip')?.remove();
  const show = () => {
    hide();
    const tip = el('div', 'tip', text), r = node.getBoundingClientRect(), top = r.top;
    document.body.append(tip);
    const half = tip.offsetWidth / 2 + 8;
    tip.style.left = Math.max(half, Math.min(document.documentElement.clientWidth - half, r.left + r.width / 2)) + 'px';
    tip.style.top = (top - 8) + 'px';
    tip.style.transform = 'translate(-50%, -100%)';
    // Scrolled away or taken off the page.
    const watch = () => {
      if (!tip.isConnected) return;
      if (node.isConnected && Math.abs(node.getBoundingClientRect().top - top) < 2) requestAnimationFrame(watch); else tip.remove();
    };
    requestAnimationFrame(watch);
  };
  node.addEventListener('mouseenter', show); node.addEventListener('focus', show);
  node.addEventListener('mouseleave', hide); node.addEventListener('blur', hide);
}

// Text such as "2 visite" for the levels of a count row.
function eventParts(s) {
  return [
    s.alto ? count(s.alto, 'tentativo di accesso', 'tentativi di accesso') : null,
    s.medio ? count(s.medio, 'controllo delle porte', 'controlli delle porte') : null,
    s.basso ? count(s.basso, 'visita', 'visite') : null,
  ].filter(Boolean);
}

// The column of one day or week: a stack of the three levels, as tall as its share of `max`.
function stackOf(s, max) {
  const stack = el('span', 'stack');
  for (const [cls, n] of [['basso', s.basso], ['medio', s.medio], ['alto', s.alto]]) {
    const seg = el('i', cls);
    seg.style.flexGrow = String(n);
    seg.hidden = n === 0;
    stack.append(seg);
  }
  stack.style.height = (max ? s.total / max * 100 : 0) + '%';
  return stack;
}

const levelNames = { alto: 'Tentativi di accesso', medio: 'Controlli delle porte', basso: 'Visite' };

// Colour key shared by the charts.
function levelLegend() {
  return el('div', 'legend',
    el('span', '', el('i', 'alto'), levelNames.alto),
    el('span', '', el('i', 'medio'), levelNames.medio),
    el('span', '', el('i', 'basso'), levelNames.basso));
}

// Column chart of the days in `stats`. `onDay(key)` runs when a column is clicked.
function barsChart(stats, onDay) {
  const max = Math.max(0, ...stats.map(s => s.total));
  const peakIndex = max > 0 ? stats.findIndex(s => s.total === max) : -1;
  const dayText = s => s.date.toLocaleDateString('it-IT', { weekday: 'long', day: 'numeric', month: 'long' });
  // Arrow keys, Home and End move between the columns; only the focused one is in the Tab order.
  const moveFocus = e => {
    const all = [...e.currentTarget.parentNode.children];
    const i = all.indexOf(e.currentTarget);
    const next = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: all.length - 1 }[e.key];
    if (next === undefined || !all[next]) return;
    e.preventDefault();
    all[next].focus();
  };
  const takeTabStop = e => [...e.currentTarget.parentNode.children].forEach(x => { x.tabIndex = x === e.currentTarget ? 0 : -1; });

  const bars = el('div', 'bars');
  stats.forEach((s, i) => {
    const parts = eventParts(s);
    const label = dayText(s) + ': ' + (parts.length ? parts.join(', ') : 'nessun evento');
    const stack = stackOf(s, max);
    const isLast = i === stats.length - 1;
    // Labels counting back from today: every 2 days, every 5 days on the 30-day view so they do not overlap.
    const step = stats.length > 14 ? 5 : 2;
    const text = isLast ? 'oggi' : (stats.length - 1 - i) % step === 0 ? s.date.toLocaleDateString('it-IT', { day: 'numeric', month: 'short' }) : null;
    const room = el('span', 'room', i === peakIndex ? el('span', 'peak', String(s.total)) : null, stack);
    const b = button('', () => onDay(s.key), room, el('span', 'x', text));
    keyed(b, 'day' + s.key);
    b.setAttribute('aria-label', label);
    b.tabIndex = isLast ? 0 : -1;
    b.addEventListener('keydown', moveFocus);
    b.addEventListener('focus', takeTabStop);
    tipOn(b, label);
    bars.append(b);
  });

  const legend = levelLegend();
  const head = ['Giorno', 'Tentativi di accesso', 'Controlli delle porte', 'Visite', 'Totale'].map(text => {
    const th = el('th', '', text);
    th.scope = 'col';
    return th;
  });
  const rows = stats.map(s => {
    const th = el('th', '', dayText(s));
    th.scope = 'row';
    return el('tr', '', th, el('td', '', String(s.alto)), el('td', '', String(s.medio)), el('td', '', String(s.basso)), el('td', '', String(s.total)));
  });
  const numbers = el('details', 'numbers', el('summary', '', 'Vedi i numeri'),
    el('table', '',
      el('caption', 'sr', 'Eventi per giorno, ultimi ' + stats.length + ' giorni'),
      el('thead', '', el('tr', '', ...head)),
      el('tbody', '', ...rows)));
  return el('div', 'chart', legend, bars, numbers);
}

// Week-by-hour grid. `onCell(day, hour)` runs when a cell with events is clicked; day 0 is Monday.
function heatChart(matrix, onCell) {
  const names = ['lunedì', 'martedì', 'mercoledì', 'giovedì', 'venerdì', 'sabato', 'domenica'];
  const max = Math.max(0, ...matrix.flat());
  const level = v => v === 0 || max === 0 ? 0 : Math.min(4, Math.ceil(v / max * 4));

  const hourHead = el('tr', '', el('th', '', el('span', 'sr', 'Giorno')), ...Array.from({ length: 24 }, (_, h) => {
    const th = el('th', '', h % 6 === 0 ? String(h) : el('span', 'sr', 'ore ' + h));  // hidden text, not a hidden cell: columns stay aligned
    th.scope = 'col';
    return th;
  }));
  const rows = matrix.map((hours, d) => {
    const dayTh = el('th', '', names[d].slice(0, 3));
    dayTh.setAttribute('aria-label', names[d]);
    dayTh.scope = 'row';
    return el('tr', '', dayTh, ...hours.map((v, h) => {
      const td = el('td', 'h' + level(v));
      const when = names[d] + ', dalle ' + h + ' alle ' + (h + 1) + ': ';
      if (v > 0) {
        const text = when + count(v, 'evento', 'eventi');
        const b = button('', () => onCell(d, h));
        b.setAttribute('aria-label', text);
        tipOn(b, text);
        td.append(b);
      } else {
        td.append(el('span', 'sr', when + 'nessun evento'));
      }
      return td;
    }));
  });
  const table = el('table', 'heat',
    el('caption', 'sr', 'Eventi per giorno della settimana e ora'),
    el('thead', '', hourHead),
    el('tbody', '', ...rows));

  const scale = el('div', 'legend', el('span', '', 'meno'), ...[0, 1, 2, 3, 4].map(l => el('i', 'h' + l)), el('span', '', 'più'));
  const perHour = Array.from({ length: 24 }, (_, h) => matrix.reduce((sum, row) => sum + (row[h] ?? 0), 0));
  const hourTh = h => { const th = el('th', '', 'dalle ' + h + ' alle ' + (h + 1)); th.scope = 'row'; return th; };
  const details = el('details', 'numbers', el('summary', '', 'Vedi i numeri'),
    el('table', '',
      el('caption', 'sr', 'Eventi per ora della giornata'),
      el('thead', '', el('tr', '', el('th', '', 'Ora'), el('th', '', 'Eventi'))),
      el('tbody', '', ...perHour.map((n, h) => el('tr', '', hourTh(h), el('td', '', String(n)))))));
  return el('div', 'chart', table, scale, details);
}

// Top services as an ordered list with a bar per entry, at most 10 rows.
function servicesChart(events, onService) {
  const counts = new Map();
  for (const e of events) if (e.service) counts.set(e.service, (counts.get(e.service) ?? 0) + 1);
  const rows = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (!rows.length) return el('p', 'tech', 'Nessun servizio da mostrare.');
  return el('ol', 'top', ...rows.map(([name, n]) => {
    const bar = el('meter');
    bar.max = rows[0][1];
    bar.value = n;
    bar.setAttribute('aria-hidden', 'true');
    return el('li', '', button('term', () => onService(name), name), el('b', '', String(n)), bar);
  }));
}

// CSV for Excel in Italian: BOM, ';' separator, CRLF rows, every field quoted.
// labelOf(address) gives the device name. Passwords are hidden unless showPasswords is true.
function csvOf(events, labelOf, showPasswords) {
  const pad = n => String(n).padStart(2, '0');
  const header = ['Data e ora', 'Indirizzo', 'Dispositivo', 'Servizio', 'Gravità', 'Cosa è successo', 'Utente', 'Password', 'Computer', 'Programma'];
  // A value that starts with a formula character gets a quote in front, so Excel shows it as text.
  const safe = value => {
    const raw = value == null ? '' : String(value);
    const lead = raw.replace(/^ +/, '');
    let text = raw.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
    if (lead && '=+-@\t\r\n'.includes(lead[0])) text = "'" + text;
    return '"' + text.replaceAll('"', '""') + '"';
  };
  const when = t => {
    const day = dayKey(t);
    if (!day) return '';
    const d = new Date(t);
    return day + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  };
  const password = e => e.password == null ? '' : showPasswords ? e.password : '(nascosta)';
  const lines = events.map(e => [when(e.time), e.source, labelOf(e.source), e.service, e.level, e.what, e.user, password(e), e.device, e.client]
    .map(safe).join(';'));
  return '\uFEFF' + [header.map(safe).join(';'), ...lines].map(line => line + '\r\n').join('');
}

// How many days the bar chart shows: 7, 14 or 30. Anything else is 14.
function barDays() {
  const v = store.get('barDays', 14);
  return [7, 14, 30].includes(v) ? v : 14;
}

// Buttons to choose how many days the bar chart shows.
function barDaysChoice() {
  const now = barDays();
  const seg = el('div', 'seg', ...[7, 14, 30].map(n => {
    const b = keyed(button('', () => { store.set('barDays', n); render(); }, n + ' giorni'), 'bars' + n);
    b.setAttribute('aria-pressed', n === now);
    return b;
  }));
  seg.setAttribute('role', 'group'); seg.setAttribute('aria-label', 'Giorni del grafico');
  return seg;
}

// 12 weeks oldest first, Monday to Sunday, ending with the current week. Counts only; no DOM.
function weekStats(events, now) {
  const today = new Date(now), y = today.getFullYear(), m = today.getMonth(), d = today.getDate();
  const monday = (today.getDay() + 6) % 7;
  const weeks = [], byKey = new Map();
  for (let w = 11; w >= 0; w--) {
    const first = d - monday - w * 7;
    const s = { start: new Date(y, m, first), alto: 0, medio: 0, basso: 0, total: 0 };
    weeks.push(s);
    for (let i = 0; i < 7; i++) byKey.set(dayKey(new Date(y, m, first + i)), s);
  }
  for (const e of events) {
    const s = byKey.get(dayKey(e.time));
    if (!s || !Object.hasOwn(levelNames, e.level)) continue;
    s[e.level]++;
    s.total++;
  }
  return weeks;
}

// Events per week, last 12 weeks, as columns split by level. Not clickable.
function weeksChart(events, now) {
  const weeks = weekStats(events, now);
  const max = Math.max(0, ...weeks.map(s => s.total));
  const peakIndex = max > 0 ? weeks.findIndex(s => s.total === max) : -1;
  const weekText = s => s.start.toLocaleDateString('it-IT', { day: 'numeric', month: 'long' });

  const bars = el('div', 'bars');
  weeks.forEach((s, i) => {
    const parts = eventParts(s);
    const label = 'Settimana dal ' + weekText(s) + ': ' + (parts.length ? parts.join(', ') : 'nessun evento');
    const isLast = i === weeks.length - 1;
    // Labels every 3 weeks, counting back from this week.
    const text = isLast ? 'questa' : (weeks.length - 1 - i) % 3 === 0 ? s.start.toLocaleDateString('it-IT', { day: 'numeric', month: 'short' }) : null;
    const room = el('span', 'room', i === peakIndex ? el('span', 'peak', String(s.total)) : null, stackOf(s, max));
    const col = el('div', 'col', room, el('span', 'x', text));
    col.setAttribute('role', 'img');
    col.setAttribute('aria-label', label);
    bars.append(col);
  });

  const head = ['Settimana', 'Tentativi di accesso', 'Controlli delle porte', 'Visite', 'Totale'].map(text => {
    const th = el('th', '', text);
    th.scope = 'col';
    return th;
  });
  const rows = weeks.map(s => {
    const th = el('th', '', 'dal ' + weekText(s));
    th.scope = 'row';
    return el('tr', '', th, el('td', '', String(s.alto)), el('td', '', String(s.medio)), el('td', '', String(s.basso)), el('td', '', String(s.total)));
  });
  const numbers = el('details', 'numbers', el('summary', '', 'Vedi i numeri'),
    el('table', '',
      el('caption', 'sr', 'Eventi per settimana, ultime ' + weeks.length + ' settimane'),
      el('thead', '', el('tr', '', ...head)),
      el('tbody', '', ...rows)));
  return el('div', 'chart', levelLegend(), bars, numbers);
}

// Share of each level in whole percentages that add up to 100 (largest remainder). null when there are no events.
function shareOf(events) {
  const levels = Object.keys(levelNames);
  const n = levels.map(l => events.filter(e => e.level === l).length);
  const total = n.reduce((a, b) => a + b, 0);
  if (!total) return null;
  const exact = n.map(x => x * 100 / total);
  const pct = exact.map(Math.floor);
  const order = levels.map((_, i) => i).sort((a, b) => (exact[b] % 1) - (exact[a] % 1));
  const rest = 100 - pct.reduce((a, b) => a + b, 0);  // read once: the loop changes the sum
  for (let k = 0; k < rest; k++) pct[order[k]]++;
  return levels.map((level, i) => ({ level, n: n[i], pct: pct[i] }));
}

// Share of each level as one horizontal bar, with the percentages in text.
function shareBar(events) {
  const shares = shareOf(events);
  if (!shares) return null;
  const bar = el('div', 'share');
  bar.setAttribute('role', 'img');
  bar.setAttribute('aria-label', shares.map(s => levelNames[s.level] + ' ' + s.pct + '%').join(', '));
  for (const s of shares) {
    const seg = el('i', s.level);
    seg.style.flexGrow = String(s.n);
    bar.append(seg);
  }
  const legend = el('div', 'legend', ...shares.map(s => el('span', '', el('i', s.level), levelNames[s.level] + ': ' + s.pct + '%')));
  return el('div', 'chart', bar, legend);
}

// Busiest weekday and hour over the last 30 days, in one sentence. '' with fewer than 5 events.
function peakWords(events, now) {
  const matrix = heatStats(events, now, 30);  // rows Monday = 0, columns hours
  const total = matrix.reduce((sum, row) => sum + row.reduce((a, b) => a + b, 0), 0);
  if (total < 5) return '';
  const argmax = list => list.indexOf(Math.max(...list));
  const days = matrix.map(row => row.reduce((a, b) => a + b, 0));
  const hours = Array.from({ length: 24 }, (_, h) => matrix.reduce((sum, row) => sum + row[h], 0));
  const names = ['il lunedì', 'il martedì', 'il mercoledì', 'il giovedì', 'il venerdì', 'il sabato', 'la domenica'];
  const h = argmax(hours);
  return 'Il giorno più movimentato è ' + names[argmax(days)] + ', l’ora più movimentata è tra le ' + h + ' e ' + (h === 23 ? 'mezzanotte' : 'le ' + (h + 1)) + '.';
}
