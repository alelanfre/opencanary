// What one device did, in words: shown in its card.
// ip: address; evs: its events, newest first. Returns nodes.
function deviceInsight(ip, evs) {
  if (!ip || ip === data.pc || !evs.length) return [];
  const s = source(ip), score = indagineScore(evs, s, known(ip), ip === data.router);
  const chart = barsChart(dayStats(evs, Date.now(), 14), key => {
    go({ tab: 'history', f: { ...NO_FILTER, ip, day: key }, ...($('panel').matches(':modal') ? { views: [] } : {}) });
    scrollTo(0, 0);
  });
  chart.querySelectorAll('[data-key]').forEach(b => { b.dataset.key = 'p-ind' + b.dataset.key; });
  const notes = indagineNotes(s);
  return [
    el('h3', '', 'La storia in breve'), el('ol', 'guide', ...indagineStory(evs)),
    el('h3', '', 'Quanto preoccuparsi'),
    el('p', '', el('span', 'tag ' + { Molto: 'alto', Abbastanza: 'medio', Poco: 'basso' }[score.level], score.level)),
    el('ul', 'guide', ...score.reasons.map(r => el('li', '', r))),
    el('h3', '', 'Ultimi 14 giorni'), chart,
    indagineBusiest(evs),
    notes.length ? el('h3', '', 'Segnali particolari') : null, ...notes,
  ].filter(Boolean);
}

// Level and reasons in words. Pure: reads only its arguments and usesMyName.
function indagineScore(evs, src, isKnown, isRouter) {
  const s = src ?? {}, logins = evs.filter(e => e.level === 'alto').length, probes = evs.filter(e => e.level === 'medio').length;
  if (!logins && !s.tool && !s.path && (isRouter || isKnown)) {
    return { level: 'Poco', reasons: [isRouter ? 'È il router: di solito controlla le porte da solo.' : 'È un dispositivo che conosci: ha solo controllato le porte.'] };
  }
  let points = 0;
  const reasons = [];
  if (logins) { points += 2; reasons.push('Ha provato a entrare ' + count(logins, 'volta', 'volte') + '.'); }
  if (logins >= 10) { points += 1; reasons.push('Ci ha riprovato molte volte.'); }
  if (logins && s.automatic != null) { points += 1; reasons.push('Lo fa in modo automatico, senza una persona davanti.'); }
  if (s.slow) { points += 1; reasons.push('Prova con calma, a distanza di ore, per non farsi notare.'); }
  if (s.style === 'one-user') { points += 1; reasons.push('Prova sempre lo stesso nome utente con password diverse.'); }
  if (s.style === 'one-password') { points += 1; reasons.push('Prova sempre la stessa password con nomi utente diversi.'); }
  if (evs.some(usesMyName)) { points += 2; reasons.push('Ha provato un nome utente che è tuo.'); }
  if (s.tool) { points += 2; reasons.push('Usa strumenti d’attacco (' + s.tool + ').'); }
  if (s.path) { points += 2; reasons.push('Ha cercato il PC e poi ha provato ad entrare entro un’ora.'); }
  if (s.scan != null) reasons.push('Ha cercato quali porte sono aperte: di solito è il primo passo di chi cerca un punto debole.');
  if (probes >= 5) reasons.push('Ha controllato le porte ' + count(probes, 'volta', 'volte') + '.');
  if (s.scan != null || probes >= 5) points += 2;  // one sign, however it shows
  if (isKnown && logins) { points += 1; reasons.push('È un dispositivo che conosci, ma non dovrebbe provare ad accedere.'); }
  if (evs.length && !logins && !probes) reasons.push(evs.every(e => e.service === 'Pagina web') ? 'Solo visite alla finta pagina, senza tentativi.' : 'Solo richieste leggere, senza tentativi di accesso.');
  if (!reasons.length) reasons.push('Nessun tentativo di accesso e nessun controllo insistente.');
  return { level: points >= 4 ? 'Molto' : points >= 2 ? 'Abbastanza' : 'Poco', reasons };
}

// Time for a phase: the words when the time is readable.
const indagineWhen = t => isNaN(Date.parse(t)) ? 'ora sconosciuta' : when(t);

// Phases in time order, each once: the first time it happened.
function indagineStory(evs) {
  const ms = e => { const t = Date.parse(e.time); return isNaN(t) ? Infinity : t; };
  const asc = [...evs].sort((a, b) => ms(a) - ms(b)), first = test => asc.find(test);
  const users = new Set(), passwords = new Set();
  for (const e of evs) {
    if (e.level !== 'alto') continue;
    if (e.user) users.add(e.user);
    if (e.password != null) passwords.add(e.password);
  }
  const extra = [users.size && count(users.size, 'nome utente diverso', 'nomi utente diversi'), passwords.size && count(passwords.size, 'password diversa', 'password diverse')].filter(Boolean);
  const logins = evs.filter(e => e.level === 'alto').length;
  const phases = [
    [first(e => e.service === 'Pagina web' && e.level === 'basso'), 'Ha aperto la finta pagina di Windows nel browser'],
    [first(e => e.service === 'Nome in rete'), 'Ha cercato il nome del PC sulla rete'],
    [first(e => e.service === 'Porta 7680'), 'Ha bussato alla porta 7680'],
    [first(e => e.level === 'medio' && e.service !== 'Scansione di porte'), 'Ha controllato alcune porte'],
    [first(e => e.service === 'Scansione di porte'), 'Ha fatto una scansione delle porte'],
    [first(e => e.level === 'alto'), 'Ha provato a entrare ' + count(logins, 'volta', 'volte') + (extra.length ? ', con ' + extra.join(' e ') : '')],
    [evs[0], 'Ultimo contatto'],
  ];
  return phases.filter(([e]) => e).map(([e, text]) => [ms(e), e.time, text]).sort((a, b) => a[0] - b[0])
    .map(([, t, text]) => el('li', '', indagineWhen(t) + ': ' + text + '.'));
}

// The 3-hour window with most events (local time), only with at least 5 dated events.
function indagineBusiest(evs) {
  const hours = new Array(24).fill(0);
  let total = 0;
  for (const e of evs) {
    const t = Date.parse(e.time);
    if (isNaN(t)) continue;
    hours[new Date(t).getHours()]++;
    total++;
  }
  if (total < 5) return null;
  let best = 0, bestN = -1;
  for (let s = 0; s < 24; s++) {
    const n = hours[s] + hours[(s + 1) % 24] + hours[(s + 2) % 24];
    if (n > bestN) { bestN = n; best = s; }
  }
  const end = (best + 3) % 24 || 24;
  return el('p', '', 'Di solito si fa vivo tra le ' + best + ' e le ' + end + ': ' + count(bestN, 'evento', 'eventi') + ' su ' + total + '.');
}

// Notes from the signals of the source (see segnali.py).
function indagineNotes(s) {
  return [
    s.slow ? el('p', 'note', 'Prova con calma: tentativi sparsi nel tempo, per non farsi notare. L’ultimo di questo tipo ' + indagineWhen(s.slow) + '.') : null,
    s.style === 'one-user' ? el('p', 'note', 'Prova sempre lo stesso nome utente, con password diverse.') : null,
    s.style === 'one-password' ? el('p', 'note', 'Prova sempre la stessa password, con nomi utente diversi.') : null,
    s.aliases?.length ? el('p', 'note', 'Lo stesso nome di computer compare anche da ' + s.aliases.map(a => label(a)).join(', ') + '.') : null,
    s.returned ? el('p', 'note', 'Si è fatto vivo di nuovo dopo ' + count(s.returned, 'giorno', 'giorni') + ' di silenzio.') : null,
    s.tool ? el('p', 'note', 'Usa strumenti d’attacco: ' + s.tool + '. Il pannello lo capisce da come il programma si presenta: può sbagliarsi.') : null,
    s.path ? el('p', 'note', 'Percorso d’attacco: ha cercato il PC e poi ha provato ad entrare ' + indagineWhen(s.path) + '.') : null,
  ].filter(Boolean);
}
