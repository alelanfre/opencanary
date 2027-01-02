# Canary su Raspberry Pi: guida di installazione

## Cos'e'

Questo progetto trasforma un Raspberry Pi (o una scheda simile con Debian a 64 bit, come l'Arduino UNO Q) in un **finto PC con Windows 11**. Serve a far uscire allo scoperto chi curioseggia nella rete. Risponde su queste porte:

- 3389: Desktop remoto (`raspberry/winsmb/winrdp.py`). Risponde come Windows 11, chiede l'accesso protetto (NLA) e rifiuta sempre. Registra chi si collega e il nome utente provato
- 22: SSH, come OpenSSH per Windows. Registra utente, password e impronta delle chiavi provate, e chiude dopo 6 tentativi
- 445: condivisione file di Windows (`raspberry/winsmb/`). Risponde come Windows 11, chiede utente e password e rifiuta sempre
- 135: servizi di Windows (RPC). Risponde come Windows 11 a chi chiede il nome del PC o l'elenco dei servizi
- 139: vecchia condivisione file (NetBIOS). Porta allo stesso accesso finto della 445
- 7680: Ottimizzazione recapito. Accetta, tace e chiude, come Windows
- 137 e 5355 (UDP): risponde a chi cerca in rete il nome del finto PC, e solo a quel nome

Le porte 135, 139, 445 e 7680 sono state confrontate con un vero Windows 11 (`raspberry/confronta.py`). I nomi in rete (137, 5355) seguono le specifiche, ma non sono stati confrontati.

Nessun login riesce mai. Ogni tentativo viene registrato. Nessuno in casa o in ufficio ha motivo di usarlo, quindi ogni accesso e' sospetto.

Fa parte di un fork non ufficiale di [OpenCanary](https://github.com/thinkst/opencanary), il progetto di Thinkst che fa da base. Questa cartella non esiste nell'originale: per problemi con questa guida non rivolgerti a Thinkst.

## Cosa serve

- Raspberry Pi OS a 64 bit (Bookworm o successivo, Python 3.10 o superiore)
- Connessione internet durante l'installazione
- Un Raspberry dedicato solo a questo progetto

## Regole di sicurezza

- Il Raspberry deve stare solo nella **rete interna** (casa o ufficio).
- **Non aprire porte sul router** verso il Raspberry.
- Il registro contiene anche le password digitate dagli attaccanti. Tienilo riservato.
- Cosa protegge e cosa no, in una pagina: [SICUREZZA.md](SICUREZZA.md).

## Passo 1: spostare l'SSH vero dalla porta 22 alla 2222

Fai questo passo **prima** di installare. Il finto PC usa la porta 22, quindi l'SSH vero deve cambiare porta.

1. Sul Raspberry, crea il file di configurazione (copia e incolla):

   ```
   echo 'Port 2222' | sudo tee /etc/ssh/sshd_config.d/canary.conf
   ```

2. Controlla che la configurazione sia corretta:

   ```
   sudo sshd -t
   ```

   Se non esce nessun messaggio di errore, va bene.

3. Riavvia SSH:

   ```
   sudo systemctl restart ssh
   ```

4. **Non chiudere la sessione aperta.** Da un secondo terminale prova:

   ```
   ssh -p 2222 utente@indirizzo-del-raspberry
   ```

   Vai avanti solo se il collegamento funziona.

Usa una chiave SSH oppure una password robusta.

## Passo 2: copiare la cartella dal PC Windows

Dal PC Windows, in un terminale aperto nella cartella che contiene `canary` (per esempio il Desktop):

```
scp -P 2222 -r canary utente@indirizzo-del-raspberry:canary
```

Sostituisci `utente` e `indirizzo-del-raspberry` con i tuoi dati.

## Passo 3: installare

Sul Raspberry:

```
cd canary
sudo bash raspberry/install.sh
```

L'installazione si puo' rilanciare: aggiorna il programma e **conserva le tue scelte** in `/etc/opencanaryd/opencanary.conf`. Se la configurazione e' vecchia, la passa ai moduli nuovi e ne lascia una copia accanto.

## Prova

Da un altro PC della rete:

- Da terminale: `ssh prova@indirizzo-del-raspberry`, con una password **finta**. Non usare mai password vere: finiscono nel registro.

Se `ssh` avvisa che l'identita' del computer e' cambiata (`REMOTE HOST IDENTIFICATION HAS CHANGED`), qui e' normale: sulla porta 22 ora risponde il finto PC e non piu' l'SSH vero. Cancella la vecchia voce con `ssh-keygen -R indirizzo-del-raspberry` e riprova.

## Vedere gli eventi

Sul Raspberry:

```
sudo tail -f /var/log/canary/canary.log
```

Ogni evento e' una riga in formato JSON. I campi principali sono:

- `src_host`: chi si e' collegato
- `dst_port`: quale servizio e' stato usato
- `logdata`: le credenziali provate

Tipi di evento (`logtype`):

- 3000 e 3001: visita e login sulla pagina web (solo se la riaccendi)
- 4000: nuova connessione SSH
- 4001: programma SSH usato da chi si collega
- 4002: login SSH
- 14001: tentativo di Desktop remoto (solo negli eventi piu' vecchi)
- 18001: collegamento alle porte 135, 139 o 445 (solo negli eventi piu' vecchi)
- 99000: collegamento alla condivisione file
- 99001: tentativo di accesso alla condivisione file (utente, dominio e nome del computer; la password non viene registrata)
- 99002: collegamento al Desktop remoto (`USERNAME`: il nome utente inviato dal client, se c'e'; altrimenti vuoto)
- 99003: tentativo di accesso al Desktop remoto (`DOMAIN`, `USERNAME` e `WORKSTATION`; la password non viene registrata)
- 99004: chiave SSH provata (`FINGERPRINT`: l'impronta)
- 99005: porta 135 (`ACTION`: cosa ha chiesto)
- 99006: porta 139 (`CALLED` e `CALLING`: i nomi usati)
- 99007: ricerca del nome del finto PC in rete
- 99008: condivisione file toccata senza provare ad accedere. "SMB1" compare solo per chi accetta soltanto quella vecchia versione
- 99009: porta 7680
- 99010: scansione di porte (vedi sotto)
- 1001: messaggi interni del programma

Negli accessi, `CLIENT` dice quale programma e' stato riconosciuto (per esempio Hydra o Nmap) o quale versione di Windows dichiara. E' un indizio, non una prova. Quando c'e' scritto "forse" o "spesso" e' solo un sospetto, e il pannello non lo conta come strumento d'attacco.

Per il Desktop remoto, `src_host` e `src_port` collegano il collegamento (99002) al tentativo di accesso (99003).

## Travestimento in rete (opzionale)

Senza questo passo la scheda si presenta in rete con il suo vero nome. Lo script inventa un nome come quelli di Windows (`DESKTOP-` e 7 caratteri), la fa rispondere al ping come Windows e spegne gli annunci automatici sulla rete locale:

```
sudo bash raspberry/travestimento.sh
```

Lancialo **prima** di `install.sh`, oppure rilancia `install.sh` subito dopo: la condivisione file e Desktop remoto usano lo stesso nome. Poi riavvia la scheda.

Il nome resta solo sulla scheda, in `/etc/opencanaryd/name`: non scriverlo nel progetto, che e' pubblico. Per usarne un altro, modifica quel file e rilancia i due script.

Lo script imita anche altri dettagli di Windows: come la scheda si presenta al router (dal collegamento Wi-Fi successivo), l'orologio preso da `time.windows.com` e un'impostazione di rete (ECN).

Il router puo' ricordare il vecchio nome della scheda. In quel caso rinominala o cancellala dall'elenco dei dispositivi nella pagina del router.

Per tornare indietro: `sudo bash raspberry/travestimento.sh --undo`. Su Arduino UNO Q, finche' e' attivo App Lab non trova piu' la scheda via Wi-Fi: usa il cavo USB.

L'SSH vero sulla porta 2222 si presenta come Debian e tradisce il trucco. Se puoi gestire la scheda in un altro modo (cavo USB sull'UNO Q, oppure monitor e tastiera), spegnilo:

```
sudo systemctl disable --now ssh.service ssh.socket
```

Per riaccenderlo: `sudo systemctl enable --now ssh.service`.

Il nome del PC e l'utente `Ufficio` sono inventati. Se li cambi, non usare quelli veri.

## Scansioni di porte (opzionale)

L'honeypot registra chi tocca le sue porte finte. Questo passo segnala anche chi ne prova altre, per scoprire quali sono aperte:

```
sudo bash raspberry/scansioni.sh
```

- Una scansione e' segnalata quando un dispositivo prova almeno 3 porte chiuse in 5 minuti. Una o due sono normali in una rete di casa.
- Riconosce anche le scansioni nascoste (pacchetti anomali) e quelle UDP, queste da almeno 10 porte.
- Il firewall prende solo nota: le porte rispondono come prima.
- Le note sono limitate, per ogni dispositivo e in totale, per non riempire il registro, quindi di una scansione molto ampia si vede solo una parte delle porte.
- Gli eventi (`logtype` 99010) stanno in `/var/log/canary-scansioni/scansioni.log`. Ogni evento dice quante porte sono state provate e per quanti secondi è durata la scansione.
- Le scansioni ancora aperte vengono salvate anche quando il servizio viene fermato.
- Il servizio ricorda al massimo 256 indirizzi alla volta: quando la tabella è piena, un nuovo indirizzo prende il posto del più vecchio che non ha ancora abbastanza porte.
- Se il disco è pieno, il servizio lo segnala una sola volta e continua a registrare.
- Se cambi le porte nella configurazione dell'honeypot, rilancia lo script.

Il modo più semplice, dal PC Windows: fai doppio clic su `pannello/aggiorna-honeypot.cmd`, che attiva tutto insieme (vedi [Aggiornare](#aggiornare)). `pannello/attiva-scansioni.cmd` attiva solo il rilevamento e la lettura via Wi-Fi. Se preferisci farlo a mano sulla scheda, dopo `scansioni.sh` rilancia `pannello/collega-wifi.cmd`: il pannello controlla da solo se la lettura è vecchia e te lo segnala.

Per toglierlo: `sudo bash raspberry/scansioni.sh --undo`.

## Porte chiuse silenziose (opzionale)

Linux risponde "chiusa" a chi prova una porta non usata; il firewall di Windows non risponde. Questo passo fa tacere le porte chiuse sulla rete Wi-Fi:

```
sudo bash raspberry/muro.sh
```

- Restano raggiungibili solo le porte finte (TCP e UDP, prese dalla configurazione), il ping e la lettura del registro dal tuo PC. Cavo USB e programmi della scheda non sono toccati.
- **Se gestisci la scheda con l'SSH vero, non usarlo:** ti chiuderebbe fuori. Lo script se ne accorge e si ferma.
- Se le regole non si caricano, la rete resta com'era.
- Se cambi le porte nella configurazione, rilancia lo script.

Per toglierlo: `sudo bash raspberry/muro.sh --undo`. Per controllare dal PC: `python raspberry/confronta.py indirizzo --chiuse`.

## Controllare la scheda

Lo script `controllo.sh` verifica che tutto sia a posto. Non cambia nulla e non chiede la password `sudo`:

```
bash raspberry/controllo.sh
```

Ogni controllo stampa una riga: `[ok]` se è a posto, `[!!]` se c'è un problema, `[--]` se senza `sudo` non può verificarlo. Controlla il servizio `canary`, le porte, il disco dei log, l'orologio, il travestimento e i servizi opzionali. Alla fine dice se è tutto a posto, quanti problemi ci sono o quanti controlli non sono riusciti. Esce con codice 1 se almeno un controllo fallisce, quindi si può usare anche da altri script.

Dal PC Windows, `pannello/controlla.cmd` fa un controllo simile senza password: dice se il cavo è collegato, se l'honeypot e il Wi-Fi funzionano e se il rilevamento delle scansioni è attivo. Se il comando di lettura sulla scheda è vecchio, ti dice di lanciare `collega-wifi.cmd`.

## Configurazione

Per modificare la configurazione:

```
sudo nano /etc/opencanaryd/opencanary.conf
sudo systemctl restart canary
```

Nel campo `ip.ignorelist` puoi inserire gli indirizzi da non registrare, per esempio uno scanner tuo. Vale anche per le scansioni di porte, senza riavviare il loro servizio.

## Avvisi

Per scelta non parte nessun avviso: gli eventi restano solo nel registro del Raspberry, quindi va controllato ogni tanto. Per aggiungere avvisi in futuro vedi `docs/alerts/`.

## Comandi utili

```
systemctl status canary
journalctl -u canary
```

Per fermare il servizio, usa `sudo systemctl stop canary`.

### Se non parte

Leggi gli ultimi messaggi con `sudo journalctl -u canary -n 30`. Se compare `226/NAMESPACE`, systemd non riesce ad applicare le protezioni scritte in `canary.service`: annota il messaggio completo prima di cambiare qualcosa.

## Limiti

- Il rilevamento delle scansioni incluso in OpenCanary (`portscan`) resta spento: richiede privilegi di root e iptables-legacy. Al suo posto c'e' `scansioni.sh`, che riconosce le connessioni normali, quelle nascoste piu' comuni e le prove UDP, ma non ogni tecnica possibile.
- L'indirizzo MAC (l'identificativo della scheda di rete) rivela il produttore. Sull'UNO Q e' Liteon, comune anche nei portatili; su un Raspberry e' riconoscibile.
- La finta schermata di accesso sul web (`raspberry/skin/`, porta 80) e' spenta: un vero Windows 11 non la mostra e tradirebbe il trucco. Per riaccenderla metti `http.enabled` a `true` nella configurazione e rilancia `install.sh`.
- Desktop remoto e condivisione file arrivano fino al rifiuto della password, ma non vanno oltre. La password non viene registrata: viaggia gia' protetta, e il registro contiene solo utente, dominio e nome del computer. Un attaccante esperto, o uno strumento che analizza a fondo il sistema, puo' accorgersi del trucco. A quel punto pero' il suo collegamento e' gia' nel registro.
- Il certificato del Desktop remoto sta in `/var/lib/canary/rdp.pem` ed e' creato al primo avvio, con il nome del finto PC. Non e' firmato da nessuna autorita': un client che avvisa del certificato non conosciuto e' normale.
- Un PC della rete che cerca cartelle condivise puo' toccare la porta 445 senza cattive intenzioni. Windows puo' anche inviare da solo il nome di chi lo usa.
- Se la scheda si accende prima del router, il finto PC riprova ogni 30 secondi a rispondere alle ricerche del suo nome (porta 5355): all'inizio puo' tacere.

## Disinstallare

Se hai preparato la lettura via Wi-Fi, prima toglila con `sudo bash raspberry/accesso-wifi.sh --undo`. Fai lo stesso con `scansioni.sh` e `muro.sh`, se li hai usati.

Se hai usato il travestimento, prima annullalo con `sudo bash raspberry/travestimento.sh --undo`.

Esegui questi comandi sul Raspberry:

```
sudo systemctl disable --now canary
sudo rm /etc/systemd/system/canary.service
sudo systemctl daemon-reload
sudo rm -r /opt/canary /etc/opencanaryd /var/lib/canary /var/log/canary /var/backups/canary
sudo userdel canary
```

Attenzione: il comando `sudo rm -r` cancella anche il registro degli eventi.

Per rimettere SSH sulla porta 22:

```
sudo rm /etc/ssh/sshd_config.d/canary.conf
sudo systemctl restart ssh
```

## Aggiornare

Con l'Arduino UNO Q collegato via USB al PC Windows: doppio clic su `pannello/aggiorna-honeypot.cmd`, leggi cosa cambiera', scrivi `s` e poi la password della scheda, una sola volta. Serve internet sulla scheda.

- Installa la versione del PC, il rilevamento delle scansioni, le porte chiuse silenziose e la lettura via Wi-Fi.
- Prima fa una copia in `/var/backups/canary` (tiene le ultime 2). Se un passo fallisce torna da solo alla versione di prima.
- Alla fine controlla servizio, lettura, scansioni, porte silenziose e le porte dei moduli accesi nella tua configurazione. Un modulo che hai spento tu non e' un errore.
- Per tornare indietro a mano: `python pannello/wifi.py --indietro`. Restano solo gli utenti di servizio e gli ultimi ritocchi del travestimento.

Su un'altra scheda: copia la cartella come al passo 2 (cancellando prima la vecchia, `rm -rf ~/canary`) e rilancia `sudo bash raspberry/install.sh`. La configurazione esistente passa da sola ai moduli nuovi, compresi Desktop remoto e porta 445 delle prime versioni, con una copia accanto. I moduli che hai spento restano spenti. `aggiorna.sh` invece attiva anche le porte silenziose: non usarlo se gestisci la scheda con l'SSH vero.

Per prendere le novita' dell'OpenCanary originale, sul PC: `git pull upstream master`.

Il nostro codice sta nelle cartelle `raspberry/` (la scheda) e `pannello/` (la pagina per leggere gli eventi dal PC).
