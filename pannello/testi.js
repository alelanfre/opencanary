// Testi del pannello: solo dati e una funzione pura.
// Caricato prima di app.js come script normale.
// Nomi globali dichiarati qui: SERVICES, OTHER_SERVICE, TYPES, STEPS, GLOSSARY, programName.

const SERVICES = {
  'SSH': {
    icon: 'terminal',
    text: 'SSH permette di aprire un terminale su questo PC da un altro computer, scrivendo comandi. Chi attacca lo cerca perché, con una password debole o rubata, può entrare e dare ordini al PC.'
  },
  'Desktop remoto': {
    icon: 'remote',
    text: 'Permette di vedere e usare lo schermo del PC da un altro computer. Chi attacca lo cerca perché, con una password debole, può controllare il PC come se fosse seduto davanti.'
  },
  'Condivisione file': {
    icon: 'folder',
    text: 'Mette a disposizione degli altri dispositivi della rete le cartelle condivise del PC. Chi attacca lo cerca per leggere documenti o per provare a scrivere file dove è permesso.'
  },
  'Pagina web': {
    icon: 'web',
    text: 'Serve a mostrare pagine web dal PC, per esempio un sito locale o un pannello di gestione. Chi attacca la cerca per trovare pagine di amministrazione poco protette.'
  },
  'FTP': {
    icon: 'upload',
    text: 'Serve a caricare e scaricare file da un server, spesso senza cifratura. Chi attacca lo cerca perché a volte accetta password deboli e permette di copiare file.'
  },
  'Porta 135': {
    icon: 'window',
    text: 'Windows la usa per far parlare tra loro i propri programmi, anche attraverso la rete. Chi attacca la cerca per capire se il PC è Windows e per provare vecchie falle del sistema.'
  },
  'Porta 139': {
    icon: 'folder',
    text: 'Nei sistemi Windows più vecchi serve alla condivisione di file e stampanti sulla rete locale. Chi attacca la cerca perché una condivisione mal protetta può esporre dei file.'
  },
  'Porta 445': {
    icon: 'folder',
    text: 'È la porta moderna di Windows per la condivisione di file. È molto cercata da chi attacca, perché viene controllata in automatico da molti programmi che girano su Internet.'
  },
  'Scansione di porte': {
    icon: 'search',
    text: 'Ha provato molte porte per vedere quali rispondono. Di solito è il primo passo di chi cerca un punto debole. Può farlo anche un programma che elenca i dispositivi di casa.'
  },
  'Nome in rete': {
    icon: 'network',
    text: 'Windows chiede sulla rete il nome dei computer vicini. Chi attacca lo fa per sapere come si chiama questo PC e se è Windows. Di solito è una richiesta normale, ma non dovrebbe arrivare da dispositivi che non riconosci.'
  },
  'Porta 7680': {
    icon: 'door',
    text: 'È la porta di Windows per l’ottimizzazione della consegna, usata per scaricare aggiornamenti tra PC. Qui il servizio è finto: accetta la connessione, sta zitto e la chiude appena riceve qualcosa che non capisce.'
  }
};

const OTHER_SERVICE = {
  icon: 'door',
  text: 'Su un PC vero questa porta può servire a programmi diversi. Qui il servizio è finto: serve solo a registrare chi bussa e che cosa prova a fare.'
};

const TYPES = { telefono: 'Telefono', tv: 'TV', pc: 'PC', stampante: 'Stampante', router: 'Router', altro: 'Altro' };

const STEPS = {
  mio: [
    ['mio1', 'Se stavi provando tu, va tutto bene: non serve fare altro.'],
    ['mio2', 'Se non eri tu, fai una scansione completa con l’antivirus.']
  ],
  router: [
    ['rt1', 'Non c’è niente di urgente da fare.'],
    ['rt2', 'Se riconosci il router come tuo, premi «Lo conosco».'],
    ['rt3', 'Controlla di nuovo solo se compaiono tentativi di accesso ripetuti.']
  ],
  routerAlto: [
    ['ra1', 'Aggiorna il software del router dalla sua pagina di amministrazione.'],
    ['ra2', 'Cambia la password di amministrazione del router, quella per entrare nelle sue impostazioni.'],
    ['ra3', 'Controlla che la gestione del router da remoto sia spenta.']
  ],
  noto: [
    ['no1', 'Non c’è niente di urgente: il dispositivo è riconosciuto.'],
    ['no2', 'Se la cosa si ripete, cerca quale programma sul dispositivo sta cercando altri apparecchi in rete.']
  ],
  notoAlto: [
    ['na1', 'Chiedi a chi usa questo dispositivo se ha aperto lui questo indirizzo: Windows, a volte, lo fa da solo.'],
    ['na2', 'Se nessuno lo ha fatto, stacca il dispositivo dal Wi-Fi.'],
    ['na3', 'Installa gli aggiornamenti e fai una scansione con l’antivirus.'],
    ['na4', 'Cambia le password usate su quel dispositivo, usando un altro dispositivo.']
  ],
  ignoto: [
    ['ig1', 'Cerca il dispositivo nell’elenco dei dispositivi collegati al router.'],
    ['ig2', 'Se lo riconosci, dagli un nome e premi «Lo conosco».'],
    ['ig3', 'Se non lo riconosci, bloccalo dal router.']
  ],
  ignotoAlto: [
    ['ia1', 'Cerca il dispositivo nell’elenco del router.'],
    ['ia2', 'Se non lo riconosci, bloccalo dal router.'],
    ['ia3', 'Cambia la password del Wi-Fi.'],
    ['ia4', 'Controlla che il router non apra porte verso l’esterno, se non ti servono.']
  ],
  condivisione: [
    ['cs1', 'Capisci di chi è il dispositivo e se qualcuno ha aperto questo indirizzo: Windows può farlo da solo.'],
    ['cs2', 'Solo se nessuno lo riconosce, bloccalo dal router.'],
    ['cs3', 'Solo se nessuno lo riconosce, cambia la password del Wi-Fi.']
  ],
  tuoNome: [
    ['tn1', 'Cambia la password dell’account che usa quel nome.'],
    ['tn2', 'Se il servizio lo permette, attiva la verifica in due passaggi.']
  ]
};

const GLOSSARY = [
  ['Honeypot', 'Un finto PC Windows lasciato acceso apposta per farsi provare. Non contiene nulla di importante: serve a registrare chi prova a entrare e come.'],
  ['Indirizzo IP', 'Il numero che identifica un dispositivo nella rete, per esempio 192.168.1.20. Nel pannello dice da dove arriva un tentativo.'],
  ['Porta', 'Un numero che indica a quale servizio è rivolta una richiesta, un po’ come un ufficio diverso per ogni numero in un palazzo.'],
  ['Servizio', 'Un programma che resta in ascolto su una porta, pronto a rispondere a chi bussa. Per esempio SSH risponde a chi vuole aprire un terminale.'],
  ['Router', 'L’apparecchio che collega in rete i dispositivi di casa e li porta su Internet. È spesso il primo punto da proteggere.'],
  ['SSH', 'Un modo per aprire un terminale su un altro computer e scrivere comandi. Se è configurato bene è un metodo sicuro: qui indica un tentativo di accesso di questo tipo.'],
  ['Desktop remoto', 'Un servizio che permette di vedere e usare lo schermo di un PC da un altro computer. Chi attacca lo cerca per entrare con password rubate o deboli.'],
  ['Condivisione file', 'La funzione che mette cartelle e file a disposizione di altri dispositivi della rete. Se è mal protetta, altri possono leggerli o modificarli.'],
  ['Scansione', 'Il controllo di molti indirizzi o porte per vedere cosa risponde. Di solito lo fa un programma, che passa in rassegna tante possibilità in poco tempo.'],
  ['Attacco automatico', 'Un tentativo fatto da un programma senza una persona davanti, che ripete le stesse prove su molti indirizzi. Non vuol dire che qualcuno ce l’abbia proprio con te.'],
  ['Utente', 'Il nome con cui si accede a un PC o a un servizio, insieme alla password. Chi attacca prova spesso nomi comuni, come admin o user.'],
  ['Programma usato', 'Il software che ha fatto la richiesta, per esempio un browser o uno strumento automatico. Il pannello lo ricava da come il dispositivo si presenta.'],
  ['Chiave SSH', 'Un modo di entrare in SSH senza scrivere la password, con un file che fa da chiave. Qui indica un tentativo che si presenta con una chiave, senza password.'],
  ['Impronta', 'Un codice corto che identifica una chiave, come una specie di firma. Serve a capire se due tentativi vengono dalla stessa chiave.'],
  ['Nome in rete', 'Il modo in cui i PC di una rete si chiedono il nome a vicenda, senza server. Il pannello registra quando qualcuno cerca il nome di questo PC finto.'],
  ['SMB1', 'Una versione molto vecchia della condivisione file di Windows, con falle note che chi attacca cerca ancora. Oggi non dovrebbe essere più usata.'],
  ['Strumento d’attacco', 'Un programma fatto per provare password o cercare falle in automatico, per esempio Hydra, Nmap o Impacket. Il pannello lo riconosce dal nome che il programma si dà.'],
  ['Percorso d’attacco', 'Succede quando lo stesso dispositivo cerca prima il PC (porta 135 o scansione di porte) e poi prova ad entrare entro un’ora. È una sequenza tipica di chi sta provando a entrare.']
];

// Turns the client identification text into a short, readable name.
// Returns null when the input is not text or the program is not recognised.
function programName(client) {
  if (typeof client !== 'string') return null;
  const s = client.trim().toLowerCase();
  if (s === '') return null;

  // Order matters: Edge before Chrome, Chrome before Safari.
  const rules = [
    [/putty/, 'PuTTY, un programma per collegarsi in SSH da Windows'],
    [/libssh2/, 'Libreria SSH usata da molti programmi (libssh2)'],
    [/libssh/, 'Libreria SSH usata da molti programmi (libssh)'],
    [/openssh.*windows/, 'Terminale di Windows (OpenSSH per Windows)'],
    [/openssh/, 'Terminale di Windows o Linux (OpenSSH)'],
    [/paramiko|asyncssh/, 'Programma Python per collegarsi in SSH (Paramiko o AsyncSSH)'],
    [/\bgo(lang)?\b/, 'Programma scritto nel linguaggio Go, spesso uno strumento automatico'],
    [/nmap/, 'Nmap, uno strumento per cercare le porte aperte su una rete'],
    [/masscan/, 'Masscan, uno strumento per controllare moltissime porte in fretta'],
    [/zgrab/, 'zgrab, uno strumento per raccogliere informazioni dai servizi di rete'],
    [/hydra|medusa/, 'Programma per provare password in automatico'],
    [/curl/, 'curl, un programma da riga di comando per richieste web'],
    [/wget/, 'Wget, un programma da riga di comando per scaricare pagine'],
    [/python-requests|aiohttp/, 'Script Python che fa richieste in automatico'],
    [/edge?\//, 'Browser Microsoft Edge'],
    [/chrome\//, 'Browser Google Chrome'],
    [/firefox\//, 'Browser Mozilla Firefox'],
    [/safari\//, 'Browser Safari']
  ];

  for (const [pattern, name] of rules) {
    if (pattern.test(s)) return name;
  }
  return null;
}

// Step-by-step help shown when the panel cannot read the honeypot board.
const GUIDE = {
  'failed': {
    title: 'Il pannello non riesce a leggere gli eventi',
    steps: [
      'La scheda può funzionare lo stesso: il problema è nel programma su questo PC.',
      'Chiudi la finestra nera del pannello e riaprilo con avvia.cmd.',
      'Se succede ancora, lancia controlla.cmd: dice che cosa non va.'
    ]
  },
  'disconnected': {
    title: 'La scheda non risponde',
    steps: [
      'Collega il cavo USB dati, non solo quello di ricarica.',
      'Aspetta circa un minuto: la scheda impiega un po’ ad avviarsi.',
      'Prova un’altra porta USB del PC.'
    ]
  },
  'no-wifi': {
    title: 'La scheda non risponde via Wi-Fi',
    steps: [
      'Controlla che la scheda sia accesa e aspetta circa un minuto.',
      'Controlla che questo PC usi lo stesso Wi-Fi della scheda.',
      'Se non basta, collegala al PC con il cavo USB: gli eventi tornano e il pannello impara il nuovo indirizzo.'
    ]
  },
  'unauthorized': {
    title: 'Il PC non è ancora autorizzato dalla scheda',
    steps: [
      'Scollega il cavo USB e ricollegalo.',
      'Se il problema resta, riavvia la scheda.'
    ]
  },
  'no-adb': {
    title: 'Manca il programma di collegamento',
    steps: [
      'Questo programma parla con la scheda via USB, e qui non è installato.',
      'Installalo con Arduino App Lab.',
      'Poi riapri il pannello.'
    ]
  },
  'denied': {
    title: 'Serve autorizzare il pannello una volta sola',
    steps: [
      'Apri PowerShell e incolla il comando che compare qui sotto.',
      'Quando te lo chiede, scrivi la password della scheda.',
      'Non serve altro: la pagina si aggiorna da sola.'
    ]
  },
  'stopped': {
    title: 'Il pannello è chiuso',
    steps: [
      'Riapri il file avvia.cmd nella cartella pannello.'
    ]
  }
};

// Three welcome steps: [title, text].
const WELCOME = [
  ['Cosa fa questa pagina', 'Registra chi bussa a questo PC finto. Verde: niente di cui preoccuparsi. Giallo: uno sconosciuto ha controllato le porte. Rosso: qualcuno ha provato ad accedere.'],
  ['Dai un nome ai dispositivi', 'Dai un nome a quelli di casa che riconosci e premi «Lo conosco»: se controllano solo le porte, la pagina resta tranquilla.'],
  ['Se diventa rosso', 'Controlla il dispositivo che compare nell’avviso. Se non lo riconosci, bloccalo dal router e cambia la password del Wi-Fi.']
];

// Keyboard shortcuts: [key, description].
const SHORTCUTS = [
  ['/', 'Cerca nella cronologia'],
  ['1', 'Vai alla scheda Dispositivi'],
  ['2', 'Vai alla scheda Cronologia'],
  ['3', 'Vai alla scheda Riepilogo'],
  ['← →', 'Evento prima o dopo, nei dettagli'],
  ['Esc', 'Chiude i dettagli'],
  ['?', 'Mostra questo elenco']
];

// Steps to turn notifications back on when the browser has blocked them.
const UNBLOCK = [
  'In Chrome o Edge, clicca l’icona a sinistra dell’indirizzo.',
  'Scegli Notifiche, poi Consenti.',
  'Ricarica la pagina.',
  'In Windows vai su Impostazioni, Sistema, Notifiche, e controlla che Non disturbare sia spento.'
];
