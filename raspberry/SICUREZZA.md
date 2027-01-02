# Sicurezza del Canary: una pagina

Questo file dice cosa registra l'honeypot, dove finiscono i dati, chi può leggerli e cosa protegge. Riguarda solo quello che c'e' nel progetto. Per l'installazione vedi [README.md](README.md).

## Cosa registra

- Chi si collega alle porte finte (22, 135, 139, 445, 3389, 7680, e 137 e 5355 in UDP) e cosa prova: utente, dominio, nome del computer, programma usato. Nessuno arriva a dare comandi: ogni accesso viene rifiutato.
- Le password digitate sull'SSH finto finiscono nel registro. Sulla condivisione file e sul Desktop remoto no: la password non viene registrata.
- Delle chiavi provate sull'SSH finto resta solo l'impronta.
- Con `scansioni.sh`: chi prova più porte chiuse in pochi minuti, quante porte e per quanti secondi.
- Il registro principale e' `/var/log/canary/canary.log`, quello delle scansioni e' `/var/log/canary-scansioni/scansioni.log`.

## Dove stanno i dati

- **Sulla scheda**: solo nei due registri sopra, più la chiave del finto Desktop remoto in `/var/lib/canary/rdp.pem` e la configurazione in `/etc/opencanaryd/`.
- **Copie di sicurezza**: ogni aggiornamento con `aggiorna.sh` salva programma e configurazione in `/var/backups/canary` (le ultime 2 copie). Il registro degli eventi non c'e'.
- **Sul PC Windows**: la chiave di lettura in `.ssh\canary-lettura`, nella cartella utente. Nomi, note e impostazioni della pagina restano nel browser.
- **Il pannello** ascolta solo su `127.0.0.1` (il PC stesso). Non risponde agli altri dispositivi della rete.

## Chi può leggere

- **Il servizio `canary`** gira con l'utente `canary`, senza privilegi di root. Scrive solo nella sua cartella di log.
- **La lettura via Wi-Fi** usa un utente dedicato, `canary-lettura`, senza password (`*`). Per entrare serve la chiave del PC, e il comando eseguito e' sempre e solo `leggi.sh`: niente terminale, niente inoltro di porte, nessun altro comando.
- **Il filtro di rete** (nftables) accetta la porta 49670 solo dall'indirizzo di rete (MAC) del PC scelto, e solo sulla rete Wi-Fi. Gli altri non ricevono risposta.
- **Il rilevamento delle scansioni** gira con un utente proprio, `canary-scansioni`, senza shell di accesso. Legge il log di sistema tramite il gruppo `systemd-journal`.
- **Chi ha la password `sudo` della scheda** può fare tutto. Non la scrivere nel progetto.

## Cosa protegge

- Il finto servizio non riesce mai ad accedere: ogni login viene rifiutato e registrato.
- Il servizio `canary` ha limiti di sistema: utente senza privilegi, filesystem di sola lettura salvo i log, nessun nuovo privilegio, memoria massima 256 MB, famiglie di indirizzi limitate.
- La lettura via Wi-Fi e' protetta da chiave SSH, senza password, con il filtro sul MAC del PC.
- Con `muro.sh`, sulla rete Wi-Fi rispondono solo le porte finte, il ping e, per il tuo PC, la lettura del registro.
- Il finto PC risponde in rete solo a chi cerca il suo nome, mai per altri nomi: non disturba i dispositivi di casa.
- Il pannello e' di sola lettura: non cambia nulla sulla scheda.

## Cosa NON protegge

- **Un attaccante con accesso alla scheda** (root, SSH vero sulla porta 2222 con password debole, accesso fisico alla scheda o alla SD) può leggere o cancellare il registro.
- **Un PC compromesso**: chi controlla il PC ha la chiave di lettura e le password già viste nel pannello.
- **La rete locale**: indirizzi e nomi di computer possono essere falsificati da chi è in rete. Il MAC del PC si può copiare, quindi il filtro non e' una prova forte.
- **Chi sa riconoscere l'honeypot**: un attaccante esperto può accorgersi del trucco. Il collegamento però resta nel registro.
- **Le password degli attaccanti nel registro**: sono in chiaro per l'SSH finto. Trattale come dati sensibili.

## Regole da non cambiare

- Il Raspberry sta solo nella rete interna.
- **Non aprire porte sul router** verso la scheda.
- Non copiare la chiave `canary-lettura` in altri posti.
- Non usare mai password vere con il finto servizio: finiscono nel registro.
