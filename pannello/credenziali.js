// What the tried names and passwords tell, without showing them.
// evs: events, newest first. Returns nodes.
const CREDENZIALI_COMMON = ['123456', 'password', '12345678', 'qwerty', 'abc123', '111111', 'admin', 'letmein', 'welcome', '123123', '1234567890', 'password1', 'iloveyou', '1234', '12345', 'dragon', 'master', 'monkey', 'sunshine', 'princess', 'football', 'baseball', 'shadow', 'superman', 'login', 'passw0rd', 'root', 'toor', 'changeme', '000000', 'qwerty123', 'secret'];
const CREDENZIALI_USERS = {
  amministratore: ['admin', 'administrator', 'root', 'amministratore', 'superuser', 'sysadmin'],
  'ospite/prova': ['guest', 'test', 'ospite', 'prova', 'demo', 'user', 'utente', 'anonymous', 'visitor'],
  servizio: ['backup', 'oracle', 'postgres', 'sa', 'ftp', 'mysql', 'www-data', 'tomcat', 'jenkins', 'pi', 'git', 'sql', 'nagios'],
};
const CREDENZIALI_USER_TEXT = { amministratore: 'da amministratore', 'ospite/prova': 'da ospite o di prova', servizio: 'di servizio', altro: 'di persona o altro' };
const CREDENZIALI_ADVICE = {
  vuota: 'Non lasciare mai la password vuota.',
  'uguale al nome utente': 'Non usare il nome utente come password.',
  'solo numeri': 'Se usi una password di soli numeri, cambiala.',
  'parola molto comune': 'Se usi una parola molto comune come password, cambiala.',
  corta: 'Se usi una password corta, allungala ad almeno 8 caratteri.',
  'lunga e mista': 'Usa una password lunga e mista, diversa per ogni servizio.',
};
// Kind of one password: vuota, uguale al nome utente, solo numeri, parola molto comune, corta, lunga e mista.
function credenzialiKind(password, user) {
  const p = String(password), u = String(user ?? '').toLowerCase();
  if (!p) return 'vuota';
  if (u && p.toLowerCase() === u) return 'uguale al nome utente';
  if (/^\d+$/.test(p)) return 'solo numeri';
  if (CREDENZIALI_COMMON.includes(p.toLowerCase())) return 'parola molto comune';
  if (p.length < 8) return 'corta';
  return 'lunga e mista';
}
function credenzialiUserKind(user) {
  const n = plainName(user);
  const kind = Object.keys(CREDENZIALI_USERS).find(k => CREDENZIALI_USERS[k].includes(n));
  return kind ?? 'altro';
}
// Average gap of the busiest burst of login attempts from one source (gaps under 5 minutes).
function credenzialiPace(evs) {
  const bySource = new Map();
  for (const e of evs) {
    const t = Date.parse(e.time);
    if (!(e.user || e.password != null) || Number.isNaN(t)) continue;
    const key = e.source ?? '';
    if (!bySource.has(key)) bySource.set(key, []);
    bySource.get(key).push(t);
  }
  let best = null;
  for (const ts of bySource.values()) {
    ts.sort((a, b) => a - b);
    let start = 0;
    for (let i = 1; i <= ts.length; i++) {
      if (i === ts.length || ts[i] - ts[i - 1] >= COVER_MS) {
        const n = i - start;
        if (n >= 2 && (!best || n > best.n)) best = { n, span: ts[i - 1] - ts[start] };
        start = i;
      }
    }
  }
  if (!best) return null;
  const s = best.span / (best.n - 1) / 1000;
  const every = s < 2 ? s.toFixed(1).replace('.', ',') + ' secondi' : s < 120 ? Math.round(s) + ' secondi' : Math.round(s / 60) + ' minuti';
  return 'In media un tentativo ogni ' + every + (s < 2 ? ': troppo veloce per una persona.' : '.');
}
// Pairs of user and password tried by more than one device.
function credenzialiShared(evs) {
  const pairs = new Map();
  for (const e of evs) {
    if (e.password == null || !e.source) continue;
    const k = JSON.stringify([e.user ?? '', e.password]);
    pairs.set(k, (pairs.get(k) ?? new Set()).add(e.source));
  }
  const n = [...pairs.values()].filter(s => s.size > 1).length;
  return n ? count(n, 'combinazione provata da più dispositivi: usa la stessa lista', 'combinazioni provate da più dispositivi: usano la stessa lista') + '.' : null;
}
function credentialNotes(evs) {
  const kinds = tally(evs.filter(e => e.password != null).map(e => credenzialiKind(e.password, e.user)));
  const names = [...new Set(evs.filter(e => e.user).map(e => plainName(e.user)))];
  const userKinds = tally(names.map(credenzialiUserKind));
  const pace = credenzialiPace(evs), shared = credenzialiShared(evs);
  return [
    kinds.length ? el('h3', '', 'Che tipo di password prova') : null,
    kinds.length ? topList(kinds, x => x) : null,
    userKinds.length ? el('p', '', 'Nomi provati: ' + userKinds.map(([k, n]) => n + ' ' + CREDENZIALI_USER_TEXT[k]).join(', ') + '.') : null,
    pace ? el('p', '', pace) : null,
    shared ? el('p', '', shared) : null,
    kinds.length ? el('div', 'quote', CREDENZIALI_ADVICE[kinds[0][0]]) : null,
  ].filter(Boolean);
}
