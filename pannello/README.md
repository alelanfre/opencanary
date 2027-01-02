# Pannello dell'honeypot

Una pagina sul tuo PC che mostra in modo leggibile chi si è collegato all'honeypot e cosa ha provato.

Fa parte di un fork non ufficiale di [OpenCanary](https://github.com/thinkst/opencanary): nel progetto originale il pannello non c'è.

Le novità di questa versione sono elencate in [NOVITA.md](NOVITA.md).

## Aprirlo

1. Collega la scheda al PC con il cavo USB, oppure prepara la [lettura via Wi-Fi](#leggere-via-wi-fi).
2. Fai doppio clic su `avvia.cmd`: il browser si apre su <http://localhost:8765>.
3. Per chiuderlo, chiudi la finestra nera.

Per aprirlo da solo quando accedi a Windows, fai doppio clic su `avvio-automatico.cmd`: la finestra nera parte ridotta a icona. Un altro doppio clic lo spegne. Se sposti la cartella del progetto, spegnilo prima e riaccendilo dopo.

La pagina si aggiorna da sola ogni 5 secondi. In alto trovi subito la risposta:

- **verde**: nessuna novità, oppure un dispositivo che conosci ha solo controllato le porte;
- **giallo**: un dispositivo che non conosci ha controllato l'honeypot, senza provare ad accedere;
- **rosso**: qualcuno ha provato ad accedere, anche se è un dispositivo che conosci.

- **Dispositivi**: chi si è collegato e cosa ha fatto. Puoi dare un nome a quelli che riconosci e segnarli con **Lo conosco**. Le etichette dicono quanto è grave.
- **Cronologia**: tutti gli eventi in ordine di tempo, con una linea che separa le novità dall'ultima visita. Puoi cercare e filtrare per periodo, dispositivo, gravità e servizio; **Esporta per Excel** salva solo gli eventi filtrati.
- **Riepilogo**: quattro numeri, gli ultimi 14 giorni, i servizi più toccati e le ore in cui succede. Le prove di questo PC non sono contate. Tocca una barra o una casella per vedere quegli eventi. Si può stampare.
- Gli eventi uguali e vicini stanno in una riga sola ("40 tentativi in 2 minuti"): toccala per vederli tutti.
- Tocca un evento per leggere cosa significa e cosa fare, con i passi da spuntare. Su schermi grandi i dettagli si aprono a lato; le frecce passano all'evento prima o dopo, Esc chiude.
- **Scansione di porte**: compare quando un dispositivo prova più porte per scoprire quali sono aperte, se hai attivato `raspberry/scansioni.sh` sulla scheda.
- **Strumenti d'attacco**: la pagina li segnala solo quando il programma dichiara il proprio nome (per esempio Hydra o Nmap). Un sospetto, come «forse Impacket», si legge nei dettagli ma non aggiunge questo avviso. Chi prova ad accedere resta comunque rosso.
- **Scheda del dispositivo**: primo e ultimo contatto, servizi toccati, nomi e password più provati. Qui scegli nome e tipo, scrivi una nota e copi un riassunto da inviare (senza password).
- **I miei nomi utente**: indica i nomi che usi davvero e la pagina ti segnala chi ne prova uno.
- **Parole tecniche**: un breve glossario, che si apre anche dalle parole sottolineate a puntini.
- **Ho controllato**: segna come visti i dispositivi di cui parla il riquadro in alto, o quello della scheda aperta. Con **Annulla** torni indietro.
- **Campanella**: un avviso di Windows quando succede qualcosa, finché la pagina resta aperta.
- **Impostazioni** (icona con i cursori in alto): tema, righe comode o compatte, quando avvisare, suono, prova dell'avviso, dispositivi conosciuti, copia di sicurezza.
- Tocca lo stato in alto per sapere se la scheda è collegata e quando è stata letta l'ultima volta. Se si scollega, restano visibili gli ultimi dati con i passi per ricollegarla.
- Il tasto Indietro del browser chiude i dettagli e annulla i filtri. Premi `?` per le scorciatoie da tastiera.
- **Ctrl+K** (o la lente in alto) apre una casella per cercare pagine, impostazioni, filtri e dispositivi. Con le frecce scegli, Invio apre, Esc chiude.
- **Tabella dei dispositivi**: da Dispositivi, «Vedi come tabella». Si ordina toccando l'intestazione, si filtra con «Cerca un dispositivo» e si esporta con «Esporta la tabella per Excel» (CSV, senza password).
- **Rapporto**: eventi, dispositivi e tentativi di un periodo, confrontati con quello precedente. Si copia come testo o si salva come file. Le prove di questo PC non ci sono.
- **Filtri rapidi** sopra la cronologia: tentativi di oggi, ultimi 7 giorni senza il tuo PC, solo il Desktop remoto. Puoi salvare i tuoi filtri con un nome breve.
- **In evidenza**: tieni in cima un dispositivo dello stesso livello di allarme.
- **Mentre non c'eri**: alla riapertura, un riquadro riassume i nuovi eventi degli altri dispositivi, con «Vedi» e «Chiudi».
- **Copia evento**, nei dettagli di un evento: copia un testo pronto da inviare, senza mai la password. Nei dettagli c'è anche la porta usata.
- **Silenzia per un'ora** e **Ore silenziose** (nelle impostazioni): niente suono né avvisi nelle ore che scegli.

Gli eventi di questo PC non fanno scattare l'allarme, perché di solito sono prove tue: stanno in fondo, sotto "Le tue prove", e puoi nasconderli.

La prima volta la pagina chiede un'autorizzazione e mostra il comando da lanciare: permette all'utente `arduino` della scheda di leggere il registro senza password.

## Leggere via Wi-Fi

Così la scheda può stare lontana dal PC, con un suo alimentatore. Si prepara una volta sola:

1. Collega la scheda con il cavo USB. PC e scheda devono usare lo stesso Wi-Fi.
2. Fai doppio clic su `collega-wifi.cmd` e scrivi la password della scheda quando la chiede.
3. Chiudi e riapri il pannello. Ora puoi staccare il cavo.

Come è protetto:

- Il PC ottiene una chiave che serve solo a leggere il registro: non apre un terminale e non esegue altri comandi.
- La scheda risponde solo al tuo PC. Per gli altri dispositivi quella porta sembra chiusa, come le vicine.
- Chi copia l'indirizzo della scheda di rete del tuo PC può accorgersi della porta, ma senza la chiave non entra.
- La chiave sta in `.ssh\canary-lettura` nella tua cartella utente: non copiarla altrove.

Se il router dà alla scheda un altro indirizzo, collegala una volta con il cavo mentre il pannello è aperto: lo impara da solo. Se cambi PC, o passi dal Wi-Fi al cavo di rete, rilancia `collega-wifi.cmd`.

Per togliere tutto, collega il cavo e lancia `python wifi.py --undo`.

## Cosa serve

Python 3.10 o superiore e `adb` (incluso in Arduino App Lab e negli strumenti Android). Per il Wi-Fi anche il Client OpenSSH, già presente in Windows 11. Nessun'altra installazione.

## Da sapere

- Risponde solo su questo PC, non agli altri dispositivi della rete. Legge soltanto: non cambia nulla sulla scheda.
- Nomi, tipi, note, spunte e nomi utente tuoi restano in questo browser: se cancelli i dati di navigazione si perdono. Dalle impostazioni puoi salvarli in un file e ripristinarli.
- Le password provate sono nascoste finché non premi l'icona dell'occhio. Si coprono da sole dopo 5 minuti o quando cambi finestra. Se sono visibili quando esporti, finiscono anche nel file.
- Mostra gli ultimi 5000 eventi di ogni file del registro.
- Con il cavo USB collegato, finché è aperto tiene occupata la scheda: chiudilo prima di scollegarla.

## Dimostrazione

`python pannello.py --demo` mostra eventi inventati su <http://localhost:8766>, senza la scheda. Scegli la situazione nell'indirizzo: `/?scena=attacco`, `router`, `tranquillo`, `molti`, `settimane`, `scansione`, `vuoto`, `scollegata`, `autorizzazione`, `usb`, `senza-adb`, `senza-wifi`, e le nuove `lento` (un dispositivo prova ogni poche ore, per giorni), `rientro` (un PC torna dopo 12 giorni di silenzio), `ostile` (testi e orari strani, che non devono rompere la pagina), `strumenti` (programmi d'attacco riconosciuti e servizi nuovi) e `spento` (il registro c'è, ma il servizio è fermo).

## File .cmd

Doppio clic, sul PC Windows:

| File | Cosa fa |
|------|---------|
| `avvia.cmd` | Apre il pannello. |
| `avvio-automatico.cmd` | Lo avvia da solo all'accesso a Windows. Un altro doppio clic lo spegne. |
| `collega-wifi.cmd` | Prepara la lettura via Wi-Fi (chiede la password della scheda). |
| `aggiorna-honeypot.cmd` | Porta sulla scheda tutta la versione nuova, con una sola password. Prima fa una copia; se qualcosa fallisce torna indietro. |
| `attiva-scansioni.cmd` | Attiva solo il rilevamento delle scansioni e la lettura via Wi-Fi. Non serve se usi `aggiorna-honeypot.cmd`. |
| `controlla.cmd` | Controlla la scheda senza password: cavo, honeypot, moduli nuovi, Wi-Fi, scansioni e porte silenziose. Dice anche se il comando di lettura è vecchio. |

## Se qualcosa non va

| Problema | Cosa fare |
|----------|-----------|
| La scheda non risponde | Collega il cavo USB dati, aspetta un minuto, prova un'altra porta USB. |
| Non risponde via Wi-Fi | Controlla che la scheda sia accesa e che PC e scheda usino lo stesso Wi-Fi. Se non basta, collega il cavo: il pannello impara il nuovo indirizzo. |
| «Il PC non è ancora autorizzato» | Scollega e ricollega il cavo USB. Se resta, riavvia la scheda. |
| «Manca il programma di collegamento» | Installa Arduino App Lab, poi riapri il pannello. |
| «Serve autorizzare il pannello» | Incolla in PowerShell il comando che compare, scrivi la password della scheda. |
| Il pannello è chiuso | Riapri `avvia.cmd`. |
| L'aggiornamento ha creato problemi | `python wifi.py --indietro` rimette la versione di prima. |
| Le scansioni non compaiono | Esegui `aggiorna-honeypot.cmd`. Con `controlla.cmd` vedi se il rilevamento è attivo. |
| La lettura via Wi-Fi è «da aggiornare» | Esegui `collega-wifi.cmd`. |
| Compare «Il pannello è stato aggiornato» | Premi «Ricarica». |

Per i casi più comuni, la pagina mostra gli stessi passi nel riquadro di stato in alto.

Test: `python -m unittest` dentro questa cartella. I test della pagina (JavaScript) richiedono Node: se Node non è installato, vengono saltati.
