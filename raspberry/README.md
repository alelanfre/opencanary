# Canary su Raspberry Pi: guida di installazione

## Cos'e'

Questo progetto trasforma un Raspberry Pi (o una scheda simile con Debian a 64 bit, come l'Arduino UNO Q) in un **finto PC con Windows 11**. Serve a far uscire allo scoperto chi curioseggia nella rete. Risponde su queste porte:

- 3389: Desktop remoto (`raspberry/winsmb/winrdp.py`). Risponde come Windows 11, chiede l'accesso protetto (NLA) e rifiuta sempre. Registra chi si collega e il nome utente provato
- 22: SSH
- 445: condivisione file di Windows (`raspberry/winsmb/`). Risponde come Windows 11, chiede utente e password e rifiuta sempre
- 135, 139: altre porte tipiche di Windows. Registrano solo chi si collega, senza imitare il servizio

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

L'installazione si puo' rilanciare: aggiorna il programma ma **non sovrascrive** il file di configurazione `/etc/opencanaryd/opencanary.conf`.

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
- 18001: collegamento alle porte 135 o 139 (e 445, negli eventi piu' vecchi)
- 99000: collegamento alla condivisione file
- 99001: tentativo di accesso alla condivisione file (utente, dominio e nome del computer; la password non viene registrata)
- 99002: collegamento al Desktop remoto (`USERNAME`: il nome utente inviato dal client, se c'e'; altrimenti vuoto)
- 99003: tentativo di accesso al Desktop remoto (`DOMAIN`, `USERNAME` e `WORKSTATION`; la password non viene registrata)
- 1001: messaggi interni del programma

Per il Desktop remoto, `src_host` e `src_port` collegano il collegamento (99002) al tentativo di accesso (99003).

## Travestimento in rete (opzionale)

Senza questo passo la scheda si presenta in rete con il suo vero nome. Lo script inventa un nome come quelli di Windows (`DESKTOP-` e 7 caratteri), la fa rispondere al ping come Windows e spegne gli annunci automatici sulla rete locale:

```
sudo bash raspberry/travestimento.sh
```

Lancialo **prima** di `install.sh`, oppure rilancia `install.sh` subito dopo: la condivisione file e Desktop remoto usano lo stesso nome. Poi riavvia la scheda.

Il nome resta solo sulla scheda, in `/etc/opencanaryd/name`: non scriverlo nel progetto, che e' pubblico. Per usarne un altro, modifica quel file e rilancia i due script.

Il router puo' ricordare il vecchio nome della scheda. In quel caso rinominala o cancellala dall'elenco dei dispositivi nella pagina del router.

Per tornare indietro: `sudo bash raspberry/travestimento.sh --undo`. Su Arduino UNO Q, finche' e' attivo App Lab non trova piu' la scheda via Wi-Fi: usa il cavo USB.

L'SSH vero sulla porta 2222 si presenta come Debian e tradisce il trucco. Se puoi gestire la scheda in un altro modo (cavo USB sull'UNO Q, oppure monitor e tastiera), spegnilo:

```
sudo systemctl disable --now ssh.service ssh.socket
```

Per riaccenderlo: `sudo systemctl enable --now ssh.service`.

Il nome del PC e l'utente `Ufficio` sono inventati. Se li cambi, non usare quelli veri.

## Configurazione

Per modificare la configurazione:

```
sudo nano /etc/opencanaryd/opencanary.conf
sudo systemctl restart canary
```

Nel campo `ip.ignorelist` puoi inserire gli indirizzi da non registrare, per esempio uno scanner tuo.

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

- Il rilevamento delle scansioni di porte (portscan) e' spento. Richiede privilegi di root, iptables-legacy e i log del kernel su file, che non sono compatibili con questo servizio senza privilegi.
- L'indirizzo MAC (l'identificativo della scheda di rete) rivela il produttore. Sull'UNO Q e' Liteon, comune anche nei portatili; su un Raspberry e' riconoscibile.
- La finta schermata di accesso sul web (`raspberry/skin/`, porta 80) e' spenta: un vero Windows 11 non la mostra e tradirebbe il trucco. Per riaccenderla metti `http.enabled` a `true` nella configurazione e rilancia `install.sh`.
- Desktop remoto e condivisione file arrivano fino al rifiuto della password, ma non vanno oltre. La password non viene registrata: viaggia gia' protetta, e il registro contiene solo utente, dominio e nome del computer. Un attaccante esperto, o uno strumento che analizza a fondo il sistema, puo' accorgersi del trucco. A quel punto pero' il suo collegamento e' gia' nel registro.
- Il certificato del Desktop remoto sta in `/var/lib/canary/rdp.pem` ed e' creato al primo avvio, con il nome del finto PC. Non e' firmato da nessuna autorita': un client che avvisa del certificato non conosciuto e' normale.
- Un PC della rete che cerca cartelle condivise puo' toccare la porta 445 senza cattive intenzioni. Windows puo' anche inviare da solo il nome di chi lo usa.

## Disinstallare

Se hai preparato la lettura via Wi-Fi, prima toglila con `sudo bash raspberry/accesso-wifi.sh --undo`.

Se hai usato il travestimento, prima annullalo con `sudo bash raspberry/travestimento.sh --undo`.

Esegui questi comandi sul Raspberry:

```
sudo systemctl disable --now canary
sudo rm /etc/systemd/system/canary.service
sudo systemctl daemon-reload
sudo rm -r /opt/canary /etc/opencanaryd /var/lib/canary /var/log/canary
sudo userdel canary
```

Attenzione: il comando `sudo rm -r` cancella anche il registro degli eventi.

Per rimettere SSH sulla porta 22:

```
sudo rm /etc/ssh/sshd_config.d/canary.conf
sudo systemctl restart ssh
```

## Aggiornare

Dal PC, nella cartella del progetto:

```
git pull upstream master
```

Poi cancella la vecchia copia sul Raspberry (`rm -rf ~/canary`, altrimenti la nuova finisce dentro la vecchia), ricopia la cartella come al passo 2 e rilancia `sudo bash raspberry/install.sh`. Configurazione e registro non vengono toccati: per usare anche la nuova configurazione del progetto, cancella prima `/etc/opencanaryd/opencanary.conf`.

Attenzione: se tieni la vecchia configurazione, nel file ci sono ancora `rdp.enabled` e `rdp.port`, e il Desktop remoto nuovo non viene attivato. Sostituisci quelle due righe con `"winrdp.enabled": true` e `"winrdp.port": 3389` prima di riavviare.

Il nostro codice sta nelle cartelle `raspberry/` (la scheda) e `pannello/` (la pagina per leggere gli eventi dal PC).
