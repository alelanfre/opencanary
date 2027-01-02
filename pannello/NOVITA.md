# Novità dell'honeypot (201-300)

Questa serie riguarda il finto PC. Le novità sulla scheda partono dopo `aggiorna-honeypot.cmd`.

## Un finto PC più credibile

- L'SSH si presenta come quello di Windows, rifiuta dopo 6 tentativi e registra anche le chiavi provate.
- Le porte 135, 139 e 7680 rispondono come un vero Windows 11, invece di limitarsi a registrare.
- Chi cerca in rete il nome del finto PC riceve risposta. Per ogni altro nome il finto PC tace.
- Le porte chiuse non rispondono più, come con il firewall di Windows.
- La scheda si presenta al router come un PC Windows.

## Attacchi riconosciuti meglio

- Il pannello indica il programma usato, se si riconosce: Hydra, Nmap, Impacket, PuTTY e altri. È un indizio, può sbagliare.
- Un programma solo sospettato («forse Impacket») non viene più segnalato come strumento d'attacco: anche app normali si presentano così. Chi prova ad accedere resta comunque rosso.
- Segnala chi cerca solo il vecchio SMB1, le scansioni nascoste e quelle UDP.
- «Percorso d'attacco»: lo stesso dispositivo prima cerca il PC e poi prova ad entrare entro un'ora.

## Aggiornamento

- `aggiorna-honeypot.cmd` fa tutto con una sola password, con copia di sicurezza e ritorno automatico se qualcosa fallisce.
- Le configurazioni vecchie passano da sole ai moduli nuovi; quelli che hai spento restano spenti.
- Il controllo finale guarda le porte accese nella tua configurazione, compresa quella del Desktop remoto.
- `controlla.cmd` dice anche se i moduli nuovi e le porte silenziose sono attivi.

# Novità del pannello (101-200)

Le migliorie di questa serie, raggruppate per tema. Ogni riga dice cosa cambia per te.

## Attivazione e controllo

- Un solo comando e una sola password attivano il rilevamento delle scansioni e aggiornano la lettura via Wi-Fi (`attiva-scansioni.cmd`).
- Il controllo della scheda (`controlla.cmd`) non chiede password e dice se cavo, honeypot, Wi-Fi e scansioni funzionano.
- Senza cavo, il controllo dice cosa non può verificare.
- Il controllo segnala quando il comando di lettura sulla scheda è vecchio e va aggiornato con `collega-wifi.cmd`.
- `raspberry/controllo.sh` verifica la scheda in sola lettura, senza `sudo`, e termina con errore se qualcosa non va.

## Sicurezza del server

- Il pannello dice al browser di non mostrarsi dentro altri siti e di non inviare l'indirizzo della pagina.
- Il pannello rifiuta le richieste ai dati che arrivano da un altro sito.
- Se la lettura della scheda fallisce, la pagina mostra un errore invece di bloccarsi, e riprova alla richiesta successiva.
- Ogni risposta con i dati dice la versione dei file in uso: dopo un aggiornamento la pagina chiede di ricaricare.
- Il pannello non rivela più la versione di Python.

## Segnali sulle fonti

- Segnala una fonte che prova con calma: molti tentativi in più ore, senza raffiche.
- Segnala una fonte che usa sempre lo stesso utente con password diverse, o tanti utenti con la stessa password.
- Mostra altri indirizzi che hanno usato lo stesso nome di computer, fino a cinque.
- Mostra quanti giorni interi una fonte è rimasta ferma prima di tornare.
- Avvisa se alcuni eventi risultano nel futuro, o se il registro è al limite e potrebbe essere incompleto.

## Scansioni di porte

- Il servizio salva anche le scansioni ancora aperte quando viene fermato, e indica quanti secondi è durata ciascuna.
- La tabella delle sorgenti è limitata: quando è piena, una nuova sorgente prende il posto della più vecchia che non ha ancora abbastanza porte.
- Una configurazione illeggibile o non valida produce un messaggio chiaro in italiano, senza dettagli tecnici.
- Se il disco è pieno, il servizio segnala il problema e continua a registrare.
- Queste funzioni partono solo dopo aver attivato il rilevamento sulla scheda con `attiva-scansioni.cmd`.

## Indagine

- La storia in breve elenca in ordine di tempo le cose fatte dal dispositivo, una sola volta ciascuna.
- «Quanto preoccuparsi» dice se il dispositivo è poco, abbastanza o molto preoccupante, e spiega perché.
- Il grafico degli ultimi 14 giorni si può aprire giorno per giorno.
- «Di solito si fa vivo» indica la fascia di 3 ore più attiva, se ce ne sono almeno 5 eventi.

## Nomi e password provati

- «Nomi e password più provati» dice che tipo di password viene provata, con un consiglio, senza mostrarle.
- Distingue i nomi da amministratore, di servizio, di prova e di persona.
- Calcola il ritmo dei tentativi e segnala se è troppo veloce per una persona.
- Segnala le stesse combinazioni provate da più dispositivi.

## Tabella, rapporto ed esportazione

- Nei Dispositivi, «Vedi come tabella» elenca tutti i dispositivi con nome, tipo, eventi e ultimo contatto.
- La tabella si ordina toccando l'intestazione di una colonna; di default vedi prima i contatti più recenti.
- «Cerca un dispositivo» filtra la tabella per nome, indirizzo o nota.
- «Esporta la tabella per Excel» salva un CSV senza password.
- Il rapporto confronta un periodo con quello precedente, e si copia come testo o si salva come file `.txt`.
- Il rapporto si può anche stampare o salvare come dati (JSON), con «password provata: sì o no» al posto della password.
- «Esporta i suoi eventi» salva in CSV tutti gli eventi di un dispositivo, senza password.

## Ricerca e navigazione

- Ctrl+K apre una casella di ricerca per pagine, impostazioni, filtri e dispositivi, usabile con le frecce e Invio.
- Ogni dispositivo trovato nel registro si apre con la sua scheda.
- Senza testo la casella mostra le ultime cinque azioni usate.
- Filtri rapidi sopra la cronologia: tentativi di oggi, ultimi 7 giorni senza il tuo PC, solo il Desktop remoto.
- «Gestisci filtri salvati» permette di rinominare o togliere i filtri, con annullamento immediato.
- Nella cronologia le parole cercate vengono evidenziate.
- Mentre scrivi, la ricerca propone le ultime 8 ricerche riuscite.

## Grafici

- Il grafico delle settimane mostra le ultime 12 settimane, divise per tipo di evento.
- Il grafico dei giorni può mostrare 7, 14 o 30 giorni, e si percorre con le frecce.
- Una barra mostra le percentuali per gravità; una frase dice il giorno e l'ora più movimentati.

## Impostazioni e aiuto

- Ore silenziose: di notte niente suono né avvisi, negli orari che scegli.
- «Silenzia per un'ora» ferma suoni e avvisi per un'ora, con un pulsante per riattivarli.
- «Testo grande» ingrandisce la pagina di circa il 15%.
- La copia di sicurezza comprende anche filtri salvati, ore silenziose, testo e dispositivi in evidenza.
- «Prova l'honeypot» spiega come provarlo da questo PC o dal telefono, con i comandi pronti da copiare.
- «Domande frequenti» risponde a dieci dubbi comuni.
- «Cancella i miei dati» toglie anche passi spuntati, segni «Ho controllato» e avvisi; mostra prima cosa viene tolto e permette di annullare subito.
- «Cosa fare se è rosso» fa rispondere a poche domande e poi mostra i passi.
- «Novità del pannello» elenca le funzioni nuove.

## Evidenza e avvisi nella pagina

- «In evidenza» tiene un dispositivo in cima tra quelli dello stesso livello di allarme.
- «Mentre non c'eri» riassume i nuovi eventi degli altri dispositivi dall'ultima visita, con «Vedi» e «Chiudi».
- «Il pannello è stato aggiornato» compare dopo un aggiornamento, con il pulsante «Ricarica».
- Ogni sezione ricorda a che punto eri arrivato; se cambi filtro si riparte dall'alto.
- I dettagli mostrano la porta usata.
- «Copia evento» copia i dati di un evento senza mai la password.

## Dimostrazione e prove

- Nuove scene della dimostrazione: `lento`, `rientro`, `ostile`, `spento`.
- La dimostrazione produce sempre dati validi e ordinati dal più recente.
- I test della pagina controllano grafici, esportazione CSV e lettura dei backup, e saltano se Node non è installato.
