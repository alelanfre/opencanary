# Da fare

- [ ] **Cambiare il vecchio nome della scheda nel router.** Servono le credenziali della Vodafone Station.
  1. Apri `http://192.168.1.1` e accedi.
  2. Nell'elenco dei dispositivi collegati cerca `eyde` (`192.168.1.21`).
  3. Rinominalo con il nome del finto PC, scritto sulla scheda nel file `/etc/opencanaryd/name`. Se non si puo' rinominare, eliminalo dall'elenco.
  4. Controlla con `nslookup 192.168.1.21`: non deve piu' comparire `eyde`.

- [ ] **Provare la scheda staccata dal PC (era prevista per il 1 gennaio 2027).** La lettura via Wi-Fi e' attiva e funziona con il cavo ancora collegato.
  1. Stacca la scheda dal PC e collegala a un alimentatore USB-C da 5 V e 3 A, dove prende bene il Wi-Fi.
  2. Aspetta un paio di minuti.
  3. Apri il pannello con `pannello/avvia.cmd` e tocca lo stato in alto: alla voce Collegamento deve comparire "Wi-Fi".
  4. Se non torna, ricollega il cavo al PC: gli eventi si leggono di nuovo da li'.

- [x] **Portare sulla scheda tutta la versione nuova** (scansioni comprese). Fatto il 2 gennaio 2027: risposte uguali a Windows 11 con `confronta.py`, porte chiuse silenziose, scansione e accesso SSH finti visti nel pannello. Il ritorno automatico alla versione di prima ha funzionato al primo tentativo, fallito.
- [ ] **Riavviare la scheda** e controllare con `pannello/controlla.cmd` che tutto riparta da solo.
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

Scritti tutti. I punti 116-120 sono attivi sulla scheda dal 2 gennaio 2027. Non ancora provati dal vivo: 101 (`aggiorna-honeypot.cmd` fa lo stesso lavoro) e 117, 194 (contrasto elevato), la stampa su carta.

### Attivazione e controllo

- [ ] 101. Rilevamento delle scansioni attivabile con una sola password (`attiva-scansioni.cmd`).
- [x] 102. Verifica finale automatica: servizio attivo e registro leggibile.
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

- [x] 116. Durata di ogni scansione.
- [ ] 117. Scansioni aperte salvate allo spegnimento.
- [x] 118. Memoria limitata anche con indirizzi falsi.
- [x] 119. Errore chiaro se la configurazione non si legge.
- [x] 120. Disco pieno segnalato senza fermare il servizio.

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

## Altri 100 miglioramenti, solo honeypot (1 gennaio 2027)

Scritti tutti e pubblicati su GitHub il 2 gennaio 2027, con le correzioni in fondo. **Nessuno e' ancora attivo sulla scheda**: serve l'aggiornamento qui sopra.

- Provato sulla scheda, in una cartella temporanea: SSH con client veri, porte 135, 139, 445 e 7680 uguali al Windows 11 di riferimento in 16 confronti, nomi in rete, regole del muro e delle scansioni in una rete isolata.
- Provato solo con comandi finti: aggiornamento, ritorno indietro, travestimento (267, 268). Manca anche la prova dopo un riavvio della scheda.
- Non confrontato con un vero Windows: nomi in rete (236-239) e Desktop remoto. Le firme dei programmi d'attacco (247-256) seguono cio' che dichiarano, senza prove con i programmi veri.

### SSH

- [x] 201. Saluto e versione come OpenSSH per Windows.
- [x] 202. Niente algoritmi antichi.
- [x] 203. Tre chiavi del server, create una volta e riusate.
- [x] 204. Algoritmi nell'ordine di OpenSSH 9.5.
- [x] 205. Stessi metodi di accesso di Windows.
- [x] 206. Accesso a domanda e risposta funzionante.
- [x] 207. Al massimo 6 tentativi.
- [x] 208. Chiavi provate registrate con l'impronta.
- [x] 209. Attesa credibile prima del rifiuto.
- [x] 210. Limite di tempo e di connessioni per dispositivo.
- [x] 211. Risposta corretta a chi non parla SSH.
- [x] 212. Saluti ostili o lunghissimi senza danni.

### Porta 135

- [x] 213. Collegamento come Windows 11.
- [x] 214. Piu' formati di dati, come nel riferimento.
- [x] 215. Servizi sconosciuti rifiutati come Windows.
- [x] 216. Nome e indirizzo del finto PC.
- [x] 217. Elenco dei servizi, a pezzi se richiesto.
- [x] 218. Ricerca di un servizio non presente.
- [x] 219. Errore uguale a Windows per richieste sbagliate.
- [x] 220. Silenzio con dati estranei.
- [x] 221. Messaggi a pezzi e richieste ripetute.
- [x] 222. Un solo evento per collegamento.
- [x] 223. Limiti di grandezza e numero.
- [x] 224. Confronto con la cattura di un vero Windows.

### Porte 139 e 7680

- [x] 225. Lettura dei nomi NetBIOS.
- [x] 226. Nomi sbagliati rifiutati come Windows.
- [x] 227. Nome giusto accettato.
- [x] 228. Nome giusto con tipo sbagliato rifiutato.
- [x] 229. Primo messaggio non valido rifiutato.
- [x] 230. Messaggi di presenza ignorati.
- [x] 231. Condivisione file vera dentro la 139.
- [x] 232. Accesso registrato senza la prova della password.
- [x] 233. Nomi chiesti e dichiarati nel registro.
- [x] 234. Porta 7680 silenziosa.
- [x] 235. Limiti di lunghezza e tempo.

### Nomi in rete

- [x] 236. Stato dei nomi, con la scheda di rete.
- [x] 237. Risposta al nome NetBIOS.
- [x] 238. Risposta al nome LLMNR.
- [x] 239. Risposta vuota per IPv6.
- [x] 240. Silenzio per ogni altro nome.
- [x] 241. Solo rete locale.
- [x] 242. Domande malformate ignorate.
- [x] 243. Un evento ogni 10 minuti per dispositivo.
- [x] 244. Attesa casuale come da specifica.
- [x] 245. Indirizzo proprio ricavato da solo.
- [x] 246. Porta occupata segnalata senza fermare il resto.

### Riconoscere gli strumenti

- [x] 247. Programmi SSH.
- [x] 248. Versione di Windows dichiarata.
- [x] 249. Impacket, con prudenza.
- [x] 250. smbclient.
- [x] 251. Nmap.
- [x] 252. Versione della condivisione file usata.
- [x] 253. Chi cerca il vecchio SMB1.
- [x] 254. Chi chiede le versioni e se ne va.
- [x] 255. Dati estranei sulla 445.
- [x] 256. Desktop remoto: protezione chiesta e programma.
- [x] 257. Mai prove di password nel registro.

### Porte silenziose e scansioni

- [x] 258. Porte chiuse silenziose (`muro.sh`).
- [x] 259. Collegamenti in corso, rete e ping salvi.
- [x] 260. Solo porte finte raggiungibili.
- [x] 261. Anche IPv6.
- [x] 262. Rete intatta se le regole non si caricano.
- [x] 263. Cavo USB e programmi interni non toccati.
- [x] 264. Scansioni nascoste.
- [x] 265. Scansioni UDP.
- [x] 266. Eventi separati per tipo.
- [x] 267. Si presenta al router come Windows.
- [x] 268. Orologio da time.windows.com.

### Installazione e aggiornamento

- [x] 269. Configurazione e pacchetto con i moduli nuovi.
- [x] 270. Vecchia configurazione adattata senza perdere le scelte.
- [x] 271. Copia con data prima di cambiare.
- [x] 272. Configurazioni illeggibili mai toccate.
- [x] 273. Mai due servizi sulla stessa porta.
- [x] 274. Un solo script (`aggiorna.sh`).
- [x] 275. Ritorno automatico se qualcosa fallisce.
- [x] 276. Ritorno a mano e controllo dello spazio.
- [x] 277. Controllo finale delle porte.
- [x] 278. Installazione piu' rapida.
- [x] 279. `controllo.sh` conosce le novita'.

### Pannello

- [x] 280. Chiavi SSH.
- [x] 281. Porta 135.
- [x] 282. Porta 139.
- [x] 283. Nome in rete.
- [x] 284. Condivisione file toccata senza accesso.
- [x] 285. Porta 7680.
- [x] 286. Programma riconosciuto nei dettagli.
- [x] 287. Scansioni nascoste e UDP.
- [x] 288. Strumenti e percorso d'attacco.
- [x] 289. Icone e spiegazioni.
- [x] 290. Scena dimostrativa `strumenti`.

### Un solo clic e prove d'insieme

- [x] 291. `aggiorna-honeypot.cmd`.
- [x] 292. Elenco dei cambiamenti e conferma.
- [x] 293. Verifica finale.
- [x] 294. `--indietro`.
- [x] 295. Stato con moduli e muro.
- [x] 296. File temporanei sempre tolti.
- [x] 297. Prove di ogni esito.
- [x] 298. Stesso nome e stessa versione ovunque.
- [x] 299. Confronto con un vero Windows (`confronta.py`).
- [x] 300. Controllo delle porte silenziose.

### Correzioni dopo la revisione (2 gennaio 2027)

Provate con le prove automatiche. Sulla scheda, in una cartella temporanea: limite dell'SSH, nomi dopo il ritorno della rete e regole del muro.

- [x] Nomi in rete: se all'avvio manca il Wi-Fi, riprova ogni 30 secondi.
- [x] SSH: chiude al sesto rifiuto, così nessuna password resta fuori dal registro.
- [x] SMB: chi offre anche SMB2 non viene più segnato come vecchio SMB1.
- [x] Migrazione: passa ai moduli nuovi anche Desktop remoto e porta 445 della prima configurazione.
- [x] Migrazione: le porte di `tcpbanner` spento non contano più come servite.
- [x] Muro: le porte UDP vengono dalla configurazione.
- [x] Verifica finale: usa le porte della configurazione della scheda, compresa la 3389.
- [x] Pannello: gli strumenti solo ipotizzati non alzano più l'allarme.
- [x] Pannello: "Ha solo aperto la pagina" compare solo per la pagina web.

### Correzioni dopo la seconda revisione (2 gennaio 2027)

Provate con le prove automatiche e installate sulla scheda; l'ultima viene dal primo aggiornamento vero.

- [x] Pannello: chi fa una scansione di porte non risulta più «Poco» preoccupante.
- [x] Pannello: l'avviso di registro molto lungo conta le righe lette, non gli eventi raggruppati.
- [x] Pannello: da Ctrl+K, su schermi stretti, pagine e filtri chiudono il pannello aperto.
- [x] Pannello: «Cancella i miei dati» toglie anche passi, segni «Ho controllato», indirizzo del PC e avvisi.
- [x] Scansioni: rispettano `ip.ignorelist`.
- [x] Migrazione: toglie le porte dei moduli spenti che ne ripetono una accesa. OpenCanary non partiva e il primo aggiornamento vero è tornato indietro da solo.
