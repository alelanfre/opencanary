# Pannello dell'honeypot

Una pagina sul tuo PC che mostra in modo leggibile chi si è collegato all'honeypot e cosa ha provato.

## Aprirlo

1. Collega la scheda al PC con il cavo USB.
2. Fai doppio clic su `avvia.cmd`: il browser si apre su <http://localhost:8765>.
3. Per chiuderlo, chiudi la finestra nera.

La pagina si aggiorna da sola ogni 5 secondi. In alto trovi subito la risposta: verde se è tutto tranquillo, rosso se un altro dispositivo ha toccato l'honeypot.

- **Dispositivi**: chi si è collegato e cosa ha fatto. Puoi dare un nome a quelli che riconosci.
- **Cronologia**: tutti gli eventi in ordine di tempo, con i filtri.
- Tocca un evento per leggere cosa significa e cosa fare.
- **Ho controllato**: riporta la pagina al verde fino al prossimo evento.
- **Campanella**: un avviso di Windows quando succede qualcosa, finché la pagina resta aperta.

Gli eventi di questo PC non fanno scattare l'allarme, perché di solito sono prove tue.

La prima volta la pagina chiede un'autorizzazione e mostra il comando da lanciare: permette all'utente `arduino` della scheda di leggere il registro senza password.

## Cosa serve

Python 3.10 o superiore e `adb` (incluso in Arduino App Lab e negli strumenti Android). Nessun'altra installazione.

## Da sapere

- Risponde solo su questo PC, non agli altri dispositivi della rete. Legge soltanto: non cambia nulla sulla scheda.
- Le password provate sono nascoste finché non premi l'icona dell'occhio.
- Mostra gli ultimi 5000 eventi di ogni file del registro.
- Finché è aperto tiene occupata la scheda: chiudilo prima di scollegarla.

Test: `python -m unittest` dentro questa cartella.
