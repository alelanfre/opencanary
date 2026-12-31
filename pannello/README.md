# Pannello dell'honeypot

Una pagina sul tuo PC che mostra in modo leggibile chi si è collegato all'honeypot e cosa ha provato.

Fa parte di un fork non ufficiale di [OpenCanary](https://github.com/thinkst/opencanary): nel progetto originale il pannello non c'è.

## Aprirlo

1. Collega la scheda al PC con il cavo USB.
2. Fai doppio clic su `avvia.cmd`: il browser si apre su <http://localhost:8765>.
3. Per chiuderlo, chiudi la finestra nera.

La pagina si aggiorna da sola ogni 5 secondi. In alto trovi subito la risposta:

- **verde**: nessuna novità, oppure un dispositivo che conosci ha solo controllato le porte;
- **giallo**: un dispositivo che non conosci ha controllato l'honeypot, senza provare ad accedere;
- **rosso**: qualcuno ha provato ad accedere, anche se è un dispositivo che conosci.

- **Dispositivi**: chi si è collegato e cosa ha fatto. Puoi dare un nome a quelli che riconosci e segnarli con **Lo conosco**. Le etichette dicono quanto è grave.
- **Cronologia**: tutti gli eventi in ordine di tempo, con i filtri e una linea che separa le novità dall'ultima visita.
- Gli eventi uguali e vicini stanno in una riga sola ("40 tentativi in 2 minuti"): toccala per vederli tutti.
- Tocca un evento per leggere cosa significa e cosa fare, con i passi da spuntare. Su schermi grandi i dettagli si aprono a lato; le frecce passano all'evento prima o dopo, Esc chiude.
- **Scheda del dispositivo**: primo e ultimo contatto, servizi toccati, nomi e password più provati. Qui scegli nome e tipo, scrivi una nota e copi un riassunto da inviare (senza password).
- **I miei nomi utente**: indica i nomi che usi davvero e la pagina ti segnala chi ne prova uno.
- **Parole tecniche**: un breve glossario, che si apre anche dalle parole sottolineate a puntini.
- **Ho controllato**: segna come visti i dispositivi di cui parla il riquadro in alto, o quello della scheda aperta. Con **Annulla** torni indietro.
- **Campanella**: un avviso di Windows quando succede qualcosa, finché la pagina resta aperta.

Gli eventi di questo PC non fanno scattare l'allarme, perché di solito sono prove tue: stanno in fondo, sotto "Le tue prove", e puoi nasconderli.

La prima volta la pagina chiede un'autorizzazione e mostra il comando da lanciare: permette all'utente `arduino` della scheda di leggere il registro senza password.

## Cosa serve

Python 3.10 o superiore e `adb` (incluso in Arduino App Lab e negli strumenti Android). Nessun'altra installazione.

## Da sapere

- Risponde solo su questo PC, non agli altri dispositivi della rete. Legge soltanto: non cambia nulla sulla scheda.
- Nomi, tipi, note, spunte e nomi utente tuoi restano in questo browser: se cancelli i dati di navigazione si perdono.
- Le password provate sono nascoste finché non premi l'icona dell'occhio.
- Mostra gli ultimi 5000 eventi di ogni file del registro.
- Finché è aperto tiene occupata la scheda: chiudilo prima di scollegarla.

## Dimostrazione

`python pannello.py --demo` mostra eventi inventati su <http://localhost:8766>, senza la scheda. Scegli la situazione nell'indirizzo: `/?scena=attacco`, `router`, `tranquillo`, `molti`, `vuoto`, `scollegata`.

Test: `python -m unittest` dentro questa cartella.
