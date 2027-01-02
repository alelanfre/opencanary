// Help pages: each returns nodes, the first one is panelTitle().
// Only fixed texts and the board address: everything is written as text, never as HTML.
const aiutoOpened = new Set();  // FAQ answers the user opened, kept across the refreshes
const AIUTO_FAQ = [
  ['Perché compare il router?', 'Il router controlla spesso i dispositivi collegati alla rete: se non prova ad accedere, di solito è normale. Se compaiono tentativi di accesso ripetuti, aggiorna il software del router e cambia la password per entrare nelle sue impostazioni.'],
  ['L’hacker può entrare davvero?', 'No. Il PC è finto e non contiene niente di importante: serve solo a registrare chi prova a entrare e come.'],
  ['Posso cambiare posto alla scheda?', 'Sì. Con la lettura via Wi-Fi la scheda può stare lontana dal PC, con un suo alimentatore. Preparala una volta sola con il file collega-wifi.cmd: se cambi PC o passi dal Wi-Fi al cavo di rete, lancialo di nuovo.'],
  ['Cosa faccio se stacco il cavo?', 'Il pannello mostra ancora gli ultimi dati e ti dice come ricollegare la scheda. Prima di staccare il cavo USB chiudi il pannello: finché è aperto tiene occupata la scheda.'],
  ['Perché giallo?', 'Giallo vuol dire che un dispositivo che non conosci ha controllato l’honeypot, senza provare ad accedere. Se lo riconosci, dagli un nome e premi «Lo conosco».'],
  ['Le mie password sono al sicuro?', 'Le password provate sono nascoste finché non premi l’icona dell’occhio, e tornano coperte da sole dopo 5 minuti o quando cambi finestra. Sono quelle che hanno provato gli altri. Se le esporti, finiscono anche nel file.'],
  ['Perché i miei eventi non fanno scattare l’allarme?', 'Gli eventi di questo PC di solito sono tue prove. Stanno in fondo, sotto «Le tue prove», e puoi nasconderli.'],
  ['Devo lasciare il pannello sempre aperto?', 'No. Con avvio-automatico.cmd il pannello parte da solo quando accedi a Windows, con la finestra ridotta a icona. La pagina si aggiorna da sola ogni 5 secondi; la campanella ti avvisa finché la pagina resta aperta.'],
  ['Dove sono salvati i nomi che do ai dispositivi?', 'Restano in questo browser. Se cancelli i dati di navigazione si perdono, quindi ogni tanto salvali in un file dalle impostazioni.'],
  ['Cos’è la scansione di porte?', 'Un dispositivo ha provato molte porte per vedere quali rispondono. Di solito è il primo passo di chi cerca un punto debole.']
];
const AIUTO_JUMPS = [
  ['faq-gloss', 'Parole tecniche', { type: 'glossary' }],
  ['faq-settings', 'Impostazioni', { type: 'settings' }],
  ['faq-status', 'Stato della scheda', { type: 'status' }],
  ['faq-wizard', 'Cosa fare se è rosso', { type: 'wizard' }]
];
// Each step asks a question (ans: answer key, text, next step) or shows the steps of STEPS[steps].
const AIUTO_WIZARD = {
  start: { q: 'Riconosci il dispositivo?', ans: [['si', 'Sì', 'known'], ['no', 'No', 'unknown'], ['boh', 'Non lo so', 'unknown']] },
  known: { q: 'Ha provato ad accedere, cioè a inserire una password?', ans: [['si', 'Sì', 'notoAlto'], ['no', 'No', 'noto']] },
  unknown: { q: 'Ha provato ad accedere, cioè a inserire una password?', ans: [['si', 'Sì', 'ignotoAlto'], ['no', 'No', 'ignoto']] },
  noto: { title: 'Dispositivo riconosciuto', steps: 'noto' },
  notoAlto: { title: 'Riconosciuto, ma ha provato ad accedere', steps: 'notoAlto' },
  ignoto: { title: 'Dispositivo sconosciuto', steps: 'ignoto' },
  ignotoAlto: { title: 'Sconosciuto, e ha provato ad accedere', steps: 'ignotoAlto' }
};
const AIUTO_NEWS = [
  ['In evidenza', 'Metti in evidenza un dispositivo: a parità di gravità resta in cima all’elenco.'],
  ['Mentre non c’eri', 'All’apertura, un riquadro riassume che cosa è successo dall’ultima visita.'],
  ['Storia in breve', 'Un riassunto in parole semplici di quello che ha fatto un dispositivo.'],
  ['Quanto preoccuparsi', 'Una risposta chiara su quanto è urgente quello che hai visto.'],
  ['Tabella', 'I dispositivi anche come tabella, da leggere a colpo d’occhio.', 'table', 'Apri la tabella'],
  ['Rapporto', 'Un rapporto per gli ultimi 7 o 30 giorni, da stampare o salvare.', 'report', 'Prepara un rapporto'],
  ['Ctrl+K', 'Premi Ctrl+K per cercare un’azione, una pagina o un dispositivo.'],
  ['Filtri salvati', 'Salva i filtri che usi spesso e riapplicali con un clic.'],
  ['Ultime 12 settimane', 'Il riepilogo mostra le ultime 12 settimane di eventi.'],
  ['Ore silenziose', 'Scegli le ore in cui il pannello non suona e non avvisa.', 'settings', 'Apri le impostazioni'],
  ['Testo grande', 'Dalle impostazioni puoi ingrandire il testo per leggere da lontano.', 'settings', 'Apri le impostazioni'],
  ['Guida se è rosso', 'Se un evento è rosso, una serie di domande ti dice cosa fare.', 'wizard', 'Apri la guida'],
  ['Prova dell’honeypot', 'Puoi provare il finto PC da questo PC, in sicurezza.', 'practice', 'Vedi come provare'],
  ['Scansioni di porte', 'Il pannello segnala quando un dispositivo prova molte porte insieme.']
];
const AIUTO_TESTS = [
  ['Terminale a distanza (SSH)', 'Prova a entrare nel finto terminale. Quando chiede la password, scrivi una password inventata.', ip => 'ssh prova@' + ip],
  ['Desktop remoto', 'Prova ad aprire lo schermo remoto. Usa un nome utente e una password inventati.', ip => 'mstsc /v:' + ip],
  ['Porta 445 (condivisione file)', 'Controlla se la porta risponde, senza entrare.', ip => 'Test-NetConnection ' + ip + ' -Port 445']
];
const AIUTO_SCENES = { tranquillo: 'Giornata tranquilla', router: 'Il router controlla i dispositivi', attacco: 'Attacco automatico', scansione: 'Scansione di porte', molti: 'Molti eventi', settimane: 'Più settimane', vuoto: 'Nessun evento', scollegata: 'Scheda scollegata', autorizzazione: 'Serve l’autorizzazione', usb: 'Collegamento USB', 'senza-adb': 'Strumento adb mancante', 'senza-wifi': 'Lettura Wi-Fi non attiva', lento: 'Tentativi lenti e sparsi', rientro: 'Ritorno dopo un’assenza', ostile: 'Testi insidiosi', spento: 'Honeypot spento', strumenti: 'Strumenti d’attacco' };
const aiutoAddress = () => /^\d{1,3}(\.\d{1,3}){3}$/.test(data?.ip ?? '') && data.ip.split('.').every(n => +n < 256) ? data.ip : 'INDIRIZZO-DELLA-SCHEDA';

function faqView(v) {
  return [panelTitle('unknown', 'Domande frequenti'),
    el('div', 'tools', ...AIUTO_JUMPS.map(([key, text, view]) => act(key, text, () => openPanel({ ...view }, true)))),
    ...AIUTO_FAQ.map(([q, a], i) => {
      const d = el('details', 'numbers', keyed(el('summary', '', q), 'p-faq' + i), el('p', 'note', a));
      d.open = aiutoOpened.has(i);
      d.ontoggle = () => { if (d.open) aiutoOpened.add(i); else aiutoOpened.delete(i); };
      return d;
    })];
}

function wizardView(v) {
  const step = Object.hasOwn(AIUTO_WIZARD, v.step) ? v.step : 'start', path = Array.isArray(v.path) ? v.path : [], node = AIUTO_WIZARD[step];
  const goTo = (next, answer) => () => {
    const cur = nav.views.at(-1);
    go({ views: [...nav.views.slice(0, -1), { type: 'wizard', step: next, path: [...(cur.path ?? []), answer] }] }, true);
  };
  const restart = keyed(button('btn text', () => go({ views: [...nav.views.slice(0, -1), { type: 'wizard', step: 'start', path: [] }] }, true), 'Ricomincia'), 'p-wiz-restart');
  const head = [panelTitle('alert', 'Cosa fare se è rosso'), path.length ? el('p', 'tech', 'Risposte: ' + path.join(' → ')) : null];
  if (node.ans) return [...head, el('h3', '', node.q),
    el('div', 'chips', ...node.ans.map(([key, text, next]) => keyed(button('btn text', goTo(next, text), text), 'p-wiz-' + key))),
    step === 'start' ? null : el('div', 'pactions', restart)];
  return [...head, el('h3', '', node.title), el('ol', 'steps', ...STEPS[node.steps].map(([, text]) => el('li', '', text))), el('div', 'pactions', restart)];
}

function practiceView(v) {
  const copyBtn = i => {
    const b = keyed(button('copy', () => copy(AIUTO_TESTS[i][2](aiutoAddress()), 'Copiato'), icon('copy')), 'p-prova' + i);
    b.title = 'Copia'; b.setAttribute('aria-label', 'Copia il comando: ' + AIUTO_TESTS[i][0]);
    return b;
  };
  return [panelTitle('shield', 'Prova l’honeypot'),
    el('p', '', 'Puoi provare il finto PC da questo PC: ogni prova compare nel pannello. Copia un comando, incollalo nella finestra del terminale e premi Invio.'),
    el('div', 'warnbox', el('p', '', 'Usa solo password inventate. Non scrivere mai la password vera di un account.')),
    ...AIUTO_TESTS.map(([name, text, cmd], i) => el('div', 'panelbox', el('h3', '', name), el('p', '', text), el('p', 'tech', cmd(aiutoAddress())), el('div', 'pactions', copyBtn(i)))),
    el('div', 'panelbox', el('h3', '', 'Dal telefono'), el('p', '', 'Con il telefono sullo stesso Wi-Fi, apri un’app per terminali SSH e collegati a ' + aiutoAddress() + ', porta 22, con nome e password inventati. Qui comparirà come un dispositivo sconosciuto, quindi in rosso: è giusto così.')),
    el('p', 'note', 'Le prove fatte da questo PC compaiono in fondo, sotto «Le tue prove».')];
}

function newsView(v) {
  return [panelTitle('list', 'Novità del pannello'),
    ...AIUTO_NEWS.map(([title, text, to, label], i) => el('div', 'panelbox', el('h3', '', title), el('p', '', text),
      to ? el('div', 'pactions', act('news' + i, label, () => openPanel({ type: to }, true))) : null))];
}

function scenesView(v) {
  if (!Array.isArray(data?.scenes)) return [panelTitle('eye', 'Dimostrazione'), el('p', '', 'Le situazioni di prova si vedono solo avviando il pannello con «python pannello.py --demo».')];
  return [panelTitle('eye', 'Dimostrazione'), el('p', '', 'Scegli una situazione: la pagina si ricarica con eventi inventati.'),
    el('div', 'chips', ...data.scenes.map(s => {
      const id = clean(s);
      return keyed(button('btn text', () => location.assign('/?scena=' + encodeURIComponent(id)), Object.hasOwn(AIUTO_SCENES, id) ? AIUTO_SCENES[id] : id), 'p-scena' + id);
    }))];
}
