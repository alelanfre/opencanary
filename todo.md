# Da fare

- [ ] **Cambiare il vecchio nome della scheda nel router.** Servono le credenziali della Vodafone Station.
  1. Apri `http://192.168.1.1` e accedi.
  2. Nell'elenco dei dispositivi collegati cerca `eyde` (`192.168.1.21`).
  3. Rinominalo con il nome del finto PC, scritto sulla scheda nel file `/etc/opencanaryd/name`. Se non si puo' rinominare, eliminalo dall'elenco.
  4. Controlla con `nslookup 192.168.1.21`: non deve piu' comparire `eyde`.

- [ ] **Provare la scheda staccata dal PC (domani, 1 gennaio 2027).** La lettura via Wi-Fi e' attiva e funziona con il cavo ancora collegato.
  1. Stacca la scheda dal PC e collegala a un alimentatore USB-C da 5 V e 3 A, dove prende bene il Wi-Fi.
  2. Aspetta un paio di minuti.
  3. Apri il pannello con `pannello/avvia.cmd` e tocca lo stato in alto: alla voce Collegamento deve comparire "Wi-Fi".
  4. Se non torna, ricollega il cavo al PC: gli eventi si leggono di nuovo da li'.

- [ ] **Attivare il rilevamento delle scansioni sulla scheda.** Provato solo a pezzi in un contenitore.
  1. Con il cavo USB collegato, fai doppio clic su `pannello/attiva-scansioni.cmd` e scrivi la password della scheda (una sola volta).
  2. Controlla con `pannello/controlla.cmd`: scansioni "attivo" e comando di lettura "aggiornato".
  3. Fai una scansione vera dal PC e guarda se compare nel pannello.
- [ ] **Accendere, se vuoi, l'avvio automatico del pannello** con `pannello/avvio-automatico.cmd`.

Non scrivere qui il nome del finto PC: il progetto su GitHub e' pubblico.

## Pannello: 100 miglioramenti

Fatte tutte e cinque le tappe. Da provare dal vivo: l'avviso della campanella e il suono.

### Tappa 2: capire e agire

- [x] 21. Pannello laterale dei dettagli su schermi grandi, finestra su quelli piccoli.
- [x] 22. Scheda del dispositivo: primo e ultimo contatto, totale, servizi, nomi provati.
- [x] 23. Passi "Cosa fare" numerati e da spuntare.
- [x] 24. Consigli diversi per router, conosciuto, sconosciuto e questo PC.
- [x] 25. Spiegazione semplice per ogni servizio (SSH, Desktop remoto, porte 135, 139 e 445).
- [x] 26. Icona propria per ogni servizio.
- [x] 27. Pulsante per aprire la pagina del router.
- [x] 28. Copiare indirizzo, utente o computer con un clic.
- [x] 29. "Copia riassunto" pronto da incollare in un messaggio.
- [x] 30. Nota personale per ogni dispositivo.
- [x] 31. Tipo di dispositivo con icona (telefono, TV, PC, stampante, router).
- [x] 32. Proposta di nome quando il dispositivo comunica il proprio.
- [x] 33. Elenco dei nomi utente più provati.
- [x] 34. Elenco delle password più provate, coperte come le altre.
- [x] 35. Avviso se il nome provato è uno di quelli che l'utente indica come propri.
- [x] 36. Eventi precedente e successivo dentro i dettagli, anche con le frecce.
- [x] 37. Dal dettaglio, "Vedi tutto di questo dispositivo".
- [x] 38. Nome tecnico del programma usato con traduzione comprensibile.
- [x] 39. Ora esatta al passaggio del mouse, relativa nel testo ("3 minuti fa").
- [x] 40. Glossario breve raggiungibile dalle parole tecniche.

### Tappa 3: cercare e vedere l'andamento

- [x] 41. Ricerca per indirizzo, nome, utente, computer e servizio.
- [x] 42. Filtro per periodo: oggi, 7 giorni, 30 giorni, tutto.
- [x] 43. Filtro per dispositivo.
- [x] 44. Filtro per gravità.
- [x] 45. Più filtri insieme, con quelli attivi sempre visibili.
- [x] 46. "Azzera filtri" e conteggio dei risultati.
- [x] 47. Numero di eventi accanto a ogni filtro.
- [x] 48. Filtri e scheda aperta conservati ricaricando la pagina.
- [x] 49. Tasto Indietro del browser che chiude dettagli e filtri.
- [x] 50. Quattro numeri in alto: eventi oggi, dispositivi, tentativi, giorni tranquilli.
- [x] 51. Grafico a barre degli ultimi 14 giorni, diviso per gravità.
- [x] 52. Clic su un giorno del grafico per filtrare la cronologia.
- [x] 53. Griglia delle ore in cui l'honeypot viene toccato di più.
- [x] 54. Servizi più toccati, con barre.
- [x] 55. Confronto con la settimana precedente, a parole.
- [x] 56. Testo alternativo e tabella per ogni grafico.
- [x] 57. Intestazioni dei giorni che restano visibili scorrendo.
- [x] 58. Caricamento automatico degli eventi più vecchi scorrendo.
- [x] 59. Esportazione in CSV degli eventi filtrati, protetta per Excel.
- [x] 60. Versione stampabile del riepilogo.

### Tappa 4: aspetto e uso dello spazio

- [x] 61. Due colonne oltre 1100 px: dispositivi a sinistra, dettagli a destra.
- [x] 62. Navigazione laterale su schermi grandi, in basso sul telefono.
- [x] 63. Terza sezione "Riepilogo" con numeri e grafici.
- [x] 64. Rosso meno invadente nel tema scuro: bordo e icona forti, sfondo sobrio.
- [x] 65. Scelta del tema: chiaro, scuro, come Windows.
- [x] 66. Scala unica di spazi, raggi e ombre.
- [x] 67. Gerarchia dei testi più netta fra titolo, dettaglio e ora.
- [x] 68. Set di icone ridisegnato con lo stesso tratto.
- [x] 69. Icona del pannello, oggi assente.
- [x] 70. Righe leggibili a 320 px, con ora e stato sotto al testo.
- [x] 71. Vista compatta o comoda.
- [x] 72. Apertura e chiusura delle schede con movimento breve.
- [x] 73. Nuovi eventi evidenziati per un attimo quando arrivano.
- [x] 74. Sagome grigie durante il primo caricamento.
- [x] 75. Stati vuoti con disegno e spiegazione utile.
- [x] 76. Colore stabile per ogni dispositivo, per riconoscerlo nelle liste.
- [x] 77. Messaggi brevi con icona e chiusura manuale.
- [x] 78. Pulsante "Torna su" nelle liste lunghe.
- [x] 79. Barra di scorrimento e selezione coerenti con il tema.
- [x] 80. Testi rivisti: frasi brevi, stesso termine per la stessa cosa.

### Tappa 5: affidabilità, accessibilità, comodità

- [x] 81. Stato della scheda: collegata, servizio attivo, ultima lettura riuscita.
- [x] 82. Se la scheda si scollega, mostrare gli ultimi dati con un avviso invece di svuotare la pagina.
- [x] 83. Tentativi di ricollegamento visibili, con "Riprova ora".
- [x] 84. Passi guidati distinti per cavo, programma `adb` e autorizzazione mancanti.
- [x] 85. "Ultimo contatto" quando la lettura è in ritardo.
- [x] 86. Prova dell'avviso dalla campanella, per sapere se funziona davvero.
- [x] 87. Avvisi solo per i livelli scelti.
- [x] 88. Suono breve facoltativo per il rosso, spento all'inizio.
- [x] 89. Il clic sull'avviso apre direttamente l'evento.
- [x] 90. Spiegare come riattivare gli avvisi bloccati dal browser.
- [x] 91. Lettore di schermo: annunciare solo le novità, non l'ora a ogni aggiornamento.
- [x] 92. Schede e filtri completi da tastiera, con relazioni corrette fra scheda e contenuto.
- [x] 93. Scorciatoie: `/` cerca, `1` `2` `3` sezioni, `?` elenco.
- [x] 94. Contrasto verificato in entrambi i temi e supporto al contrasto elevato di Windows.
- [x] 95. Aree da toccare di almeno 44 px e testo ingrandibile al 200%.
- [x] 96. Pagina delle impostazioni: tema, densità, avvisi, dispositivi conosciuti.
- [x] 97. Salvare e ripristinare nomi, note e impostazioni in un file.
- [x] 98. Password di nuovo coperte dopo 5 minuti o cambiando finestra.
- [x] 99. Prima visita guidata in tre passi, saltabile.
- [x] 100. Aggiornamento delle sole parti cambiate, fluido anche con 5000 eventi.

## Altri 100 miglioramenti (31 dicembre 2026)

Scritti tutti. I punti 116-120 iniziano a lavorare solo dopo l'attivazione sulla scheda. Non ancora provati dal vivo: 101-102 e 117 (servono la scheda e la password), 194 (contrasto elevato), la stampa su carta.

### Attivazione e controllo

- [ ] 101. Rilevamento delle scansioni attivabile con una sola password (`attiva-scansioni.cmd`).
- [ ] 102. Verifica finale automatica: servizio attivo e registro leggibile.
- [x] 103. Stato della scheda senza password (`controlla.cmd`).
- [x] 104. Segnalazione del comando di lettura vecchio sulla scheda.
- [x] 105. Prove automatiche di `wifi.py`.

### Sicurezza del pannello

- [x] 106. Intestazioni di sicurezza più severe.
- [x] 107. Dati rifiutati alle richieste di altri siti.
- [x] 108. Errore di lettura mostrato con i passi da fare, senza bloccare la pagina.
- [x] 109. Versione dei file in ogni risposta.
- [x] 110. Versione di Python non più visibile.

### Segnali nuovi

- [x] 111. Tentativi lenti e sparsi.
- [x] 112. Stesso utente con molte password, o stessa password con molti utenti.
- [x] 113. Stesso nome di computer da più indirizzi.
- [x] 114. Ritorno dopo giorni di silenzio.
- [x] 115. Avviso per orologio avanti o registro troppo lungo.

### Servizio delle scansioni

- [ ] 116. Durata di ogni scansione.
- [ ] 117. Scansioni aperte salvate allo spegnimento.
- [ ] 118. Memoria limitata anche con indirizzi falsi.
- [ ] 119. Errore chiaro se la configurazione non si legge.
- [ ] 120. Disco pieno segnalato senza fermare il servizio.

### Controllo della scheda (`controllo.sh`)

- [x] 121. Servizio e porte finte.
- [x] 122. Spazio per i registri.
- [x] 123. Orologio.
- [x] 124. Travestimento da PC Windows.
- [x] 125. Servizi opzionali.

### Prove dei finti protocolli

- [x] 126. Messaggi danneggiati alla condivisione file.
- [x] 127. Messaggi danneggiati al Desktop remoto.
- [x] 128. Accesso spezzato in pezzi piccolissimi.
- [x] 129. Limiti di lunghezza su Desktop remoto e condivisione file.
- [x] 130. Prova della password mai registrata.

### Scheda del dispositivo

- [x] 131. Storia in breve.
- [x] 132. Quanto preoccuparsi, con i motivi.
- [x] 133. Ultimi 14 giorni.
- [x] 134. Fascia oraria abituale.
- [x] 135. Segnali particolari a parole.

### Nomi e password provati

- [x] 136. Tipi di password, senza mostrarle.
- [x] 137. Tipi di nomi utente.
- [x] 138. Ritmo dei tentativi.
- [x] 139. Combinazioni usate da più dispositivi.
- [x] 140. Un consiglio pratico.

### Tabella dei dispositivi

- [x] 141. Tutti i dispositivi in una tabella.
- [x] 142. Ordine per colonna.
- [x] 143. Ricerca.
- [x] 144. Nascondere chi tace da 30 giorni.
- [x] 145. Esportazione per Excel.

### Rapporto

- [x] 146. Rapporto di 7 giorni, 30 giorni o tutto.
- [x] 147. Copia come testo.
- [x] 148. File di testo.
- [x] 149. File di dati senza password.
- [x] 150. Esportazione di un solo dispositivo.

### Ricerca delle azioni (Ctrl+K)

- [x] 151. Pagine e comandi.
- [x] 152. Dispositivi.
- [x] 153. Filtri per servizio e gravità.
- [x] 154. Ultime azioni usate.
- [x] 155. Uso completo da tastiera.

### Filtri

- [x] 156. Filtri rapidi.
- [x] 157. Filtri salvati.
- [x] 158. Rinominare e togliere i filtri.
- [x] 159. Ricerche recenti.
- [x] 160. Parole cercate evidenziate.

### Grafici

- [x] 161. Ultime 12 settimane.
- [x] 162. Scelta di 7, 14 o 30 giorni.
- [x] 163. Giorno e ora più movimentati.
- [x] 164. Percentuali per gravità.
- [x] 165. Frecce per muoversi fra le colonne.

### Impostazioni

- [x] 166. Ore silenziose.
- [x] 167. Silenzio per un'ora.
- [x] 168. Testo grande.
- [x] 169. Cancellazione dei propri dati, con annullamento.
- [x] 170. Copia di sicurezza più completa.

### Aiuto

- [x] 171. Domande frequenti.
- [x] 172. Collegamenti fra le pagine di aiuto.
- [x] 173. Guida a domande «Cosa fare se è rosso».
- [x] 174. Come provare l'honeypot da PC e telefono.
- [x] 175. Novità e scelta della scena dimostrativa.

### Dimostrazione

- [x] 176. Scena con tentativi lenti.
- [x] 177. Scena con un ritorno.
- [x] 178. Scena con testi insidiosi.
- [x] 179. Scena con l'honeypot spento.
- [x] 180. Prove automatiche su tutte le scene.

### Prove della pagina

- [x] 181. Grafici e cambio dell'ora.
- [x] 182. Esportazione per Excel.
- [x] 183. Copia di sicurezza danneggiata.
- [x] 184. Script compatibili fra loro.
- [x] 185. File, icone e riferimenti tutti presenti.

### Pagina principale

- [x] 186. Dispositivi in evidenza.
- [x] 187. «Mentre non c'eri».
- [x] 188. Posizione ricordata in ogni sezione.
- [x] 189. Avviso quando il pannello è aggiornato.
- [x] 190. Porta usata e «Copia evento».

### Aspetto

- [x] 191. Stile unico per le parti nuove.
- [x] 192. Testo grande in tutta la pagina.
- [x] 193. Pagina intera a 320 px senza scorrere di lato.
- [x] 194. Contrasto elevato di Windows.
- [x] 195. Stampa pulita del rapporto.

### Guide

- [x] 196. Guida del pannello aggiornata.
- [x] 197. Guida della scheda aggiornata.
- [x] 198. Tabella «Se qualcosa non va».
- [x] 199. Pagina sulla sicurezza (`SICUREZZA.md`).
- [x] 200. Elenco delle novità (`NOVITA.md`).
