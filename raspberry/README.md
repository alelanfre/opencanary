# Canary su Raspberry Pi: guida di installazione

## Cos'e'

Questo progetto installa un **finto NAS** (un disco di rete) su un Raspberry Pi. Il finto NAS risponde su tre servizi:

- FTP sulla porta 21
- Web sulla porta 80
- SSH sulla porta 22

Nessun login riesce mai. Ogni tentativo viene registrato. Nessuno in casa o in ufficio ha motivo di usarlo, quindi ogni accesso e' sospetto.

Il programma e' basato su OpenCanary.

## Cosa serve

- Raspberry Pi OS a 64 bit (Bookworm o successivo, Python 3.10 o superiore)
- Connessione internet durante l'installazione
- Un Raspberry dedicato solo a questo progetto

## Regole di sicurezza

- Il Raspberry deve stare solo nella **rete interna** (casa o ufficio).
- **Non aprire porte sul router** verso il Raspberry.
- Il registro contiene anche le password digitate dagli attaccanti. Tienilo riservato.

## Passo 1: spostare l'SSH vero dalla porta 22 alla 2222

Fai questo passo **prima** di installare. Il finto NAS usa la porta 22, quindi l'SSH vero deve cambiare porta.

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

- Apri nel browser `http://indirizzo-del-raspberry` e inserisci credenziali **finte**. Non usare mai password vere: finiscono nel registro.
- Oppure, da terminale: `ssh prova@indirizzo-del-raspberry`

Se `ssh` avvisa che l'identita' del computer e' cambiata (`REMOTE HOST IDENTIFICATION HAS CHANGED`), qui e' normale: sulla porta 22 ora risponde il finto NAS e non piu' l'SSH vero. Cancella la vecchia voce con `ssh-keygen -R indirizzo-del-raspberry` e riprova.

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

- 2000: login FTP
- 3000: visita web
- 3001: login web
- 4000: nuova connessione SSH
- 4001: programma SSH usato da chi si collega
- 4002: login SSH
- 1001: messaggi interni del programma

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
- L'indirizzo MAC (l'identificativo della scheda di rete) rivela che il dispositivo e' un Raspberry Pi.
- Un attaccante esperto puo' riconoscere un honeypot.

## Disinstallare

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

Poi cancella la vecchia copia sul Raspberry (`rm -rf ~/canary`, altrimenti la nuova finisce dentro la vecchia), ricopia la cartella come al passo 2 e rilancia `sudo bash raspberry/install.sh`. Configurazione e registro non vengono toccati.

Tutto il nostro codice sta nella cartella `raspberry/`.
