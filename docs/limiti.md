# Limiti dello studio

Cosa non si può concludere da questi risultati, e perché.

## Il benchmark
- **Codice sintetico.** I casi sono file piccoli, con un solo punto di ingresso e controlli
  evidenti. Un cercatore di pattern
  come Semgrep è penalizzato più di quanto lo sarebbe su codice reale, e un modello che
  ragiona sul codice è favorito. I punteggi non vanno estesi al codice di produzione.
- **Analizzati solo Flask e FastApi** Le altre cartelle del benchmark Django e le versioni legacy, non sono state provate.

## Il campione
- **6 categorie su 18**, scelte perché Vulnhuntr cerca solo 7 classi di vulnerabilità. Il
  campione definito dall'ambito di uno strumento può favorirlo. L'analisi di sensibilità su
  Flask (4 categorie, senza pathtraver e ssrf, dove Semgrep non rileva nulla) mostra che il
  vantaggio di Gemini su Semgrep non dipende da questa scelta, ma resta una scelta.
- **Qwen: 120 casi per framework, una sola corsa ciascuno.** I tre strumenti sono confrontati sugli stessi
  120 casi di Flask e sugli stessi 120 di FastAPI. Il rumore di Qwen tra corse non è misurato: il suo
  punteggio cambia di 6,7 punti tra i due framework (+43,3 e +36,7), mentre Gemini cambia di 1,7. I
  giri da 12 casi del primo periodo non sono più usati nei confronti (le schede di `docs/analisi_casi.md`
  riguardano il primo giro di Flask).

## Quanto fidarsi dei numeri
- **Peso di un caso.** Sui 120 casi (60 vulnerabili e 60 sicuri) un caso sposta lo Score di
  1,7 punti; in una singola categoria (10 e 10) di 10 punti.
- **Gemini contro Qwen (120 casi per framework).** Su Flask Gemini +60,0 (corsa 1) e +58,3 (corsa 2),
  Qwen +43,3: 15-17 punti, circa 10 casi netti. Su FastAPI Gemini +58,3, Qwen +36,7: 21,7 punti, circa 13
  casi netti. In entrambi i framework la distanza è più grande dello scarto tra le due corse di Gemini
  (1,7 punti) e l'ordine non cambia togliendo pathtraver e ssrf (il distacco sale a 27,5 e 37,5 punti).
  Ma Qwen è stato eseguito una sola volta per framework e non sono stati calcolati intervalli di
  confidenza: la direzione (Gemini sopra Qwen) è coerente.
- **Qwen contro Semgrep (120 casi per framework).** Flask: +43,3 contro +6,7, cioè 36,7 punti (circa 22
  casi netti). FastAPI: +36,7 contro +6,7, cioè 30,0 punti (circa 18 casi netti). Più grandi del rumore
  osservato su Gemini, con la stessa cautela su Qwen non ripetuto.
- **Gemini contro Semgrep (120 casi).** La distanza è tra 51,7 e 53,3 punti (+58,3 e +60,0
  contro +6,7), l'effetto di circa trenta casi, ben più dei 1,7 punti di scarto tra le due corse
  di Gemini. È la conclusione più solida dello studio, nei limiti del benchmark sintetico.
- **Singole categorie.** Con 20 casi per categoria le differenze tra categorie o tra framework
  (per esempio ssrf) non sono interpretabili.
- **Rumore tra corse.** Misurato solo per Gemini su Flask: 13 verdetti su 120 cambiati, Score
  +60,0 e +58,3. Per Qwen e per FastAPI non è misurato.

## Le misure
- **Poche esecuzioni.** Semgrep è deterministico. Gemini è stato eseguito due volte su Flask:
  il punteggio varia di 1,7 punti (+60,0 e +58,3) ma circa l'11% dei verdetti dei singoli
  casi cambia da una corsa all'altra. Qwen è stato eseguito una volta su Flask e una su FastAPI.
- **Una sola corsa su FastAPI.** Gemini è stato eseguito una volta sul campione FastAPI
  (+58,3, dentro l'intervallo delle due corse su Flask: +58,3 e +60,0). Su ssrf segnala tutti e
  10 i casi sicuri, contro 6-7 su 10 in Flask: con una sola corsa non si distingue un effetto
  del framework dal rumore. La ripetizione non è stata fatta.
- **Qwen su FastAPI: 120 casi, una corsa.** 10 esecuzioni sono finite con `Validation failed` (compresi
  00070 e 00116, sqli) e non sono state rieseguite: rifare solo i casi falliti avvantaggerebbe il modello.
  Per 5 di esse non esiste alcun rapporto valido e il caso conta come "nessun rilevamento".
- **Confidenza non calibrata.** Entrambi i modelli riportano confidenza 9-10 anche sui falsi
  positivi e sui rapporti "nessuna vulnerabilità", quindi la soglia non
  filtra nulla in pratica.
- **Regola del verdetto** fissata prima dei risultati: un caso è rilevato se l'ultimo rapporto
  valido per il tipo di vulnerabilità elenca almeno una vulnerabilità con confidenza ≥ 7.
- **Mappatura delle CWE.** SQLI→89, XSS→79, SSRF→918, LFI e AFO→22, RCE→78 e 94, IDOR→639.
  Con RCE su due CWE la precisione del nome è 0,5 su cmdi e codeinj (non influisce sul
  punteggio).
- **Effetto dello scorer su Semgrep.** In modalità `cwe` una rilevazione con CWE diversa da
  quella attesa non conta: 00009 (CWE-939 invece di 918) e 00035 (CWE-96 invece di 79) sono
  falsi negativi anche se Semgrep ha segnalato la riga giusta.

## Gli strumenti
- **Modelli piccoli e gratuiti.** Qwen3 4B quantizzato a 4 bit (CPU e scheda grafica integrata) e Gemini 3.1 Flash Lite
  (piano gratuito). Modelli più grandi potrebbero dare risultati diversi, e quote e modelli
  del piano gratuito possono cambiare nel tempo.
- **Errori di Vulnhuntr.** Si interrompe con `Validation failed` se la risposta del modello
  non è nel formato atteso; Vulnhuntr non riprova, il runner rilancia una volta. Un caso senza
  rapporto valido conta come "nessun rilevamento" ed è riportato a parte: 3-4 casi su 120 per
  corsa di Gemini su Flask, 0 su 120 con Gemini su FastAPI, 3 su 120 con Qwen su Flask e 5 su 120 con Qwen su FastAPI (le altre esecuzioni di Qwen terminate con
  `Validation failed` hanno comunque un rapporto valido).
- **Semgrep CE con regole della community** (non Pro): l'analisi del flusso dei dati è
  limitata rispetto alla versione commerciale, quindi non si può estendere il risultato a
  quella versione. I SARIF grezzi di Semgrep non sono nel repository (cartella ignorata da
  Git): si ricostruiscono con `scripts/run_semgrep.ps1` per Flask e con il comando indicato nel
  README per FastAPI.

## Il processo
- **Scostamenti dal metodo.** Il caso 00031 (Gemini) è stato rieseguito dopo un problema di
  ambiente (versione di Python usata dal sottoprocesso). Nella ripetizione, 21 esecuzioni
  interrotte da errori del servizio (19 con 503, un timeout, una interrotta a mano) sono state
  rifatte; i log dei tentativi sono in `results/archivio/`. Gli errori `Validation failed`
  non sono stati rieseguiti.
- **Disponibilità del servizio.** Il 2026-12-10, dalla tarda mattinata al pomeriggio, il modello
  Gemini ha risposto con 503 "high demand" a quasi tutte le richieste di Vulnhuntr (una richiesta
  minima dava 200). La corsa su FastAPI è stata rifatta da zero dopo il ripristino, verso sera.
- **Qwen: CPU poi GPU.** I primi circa 40 casi di Flask e i primi 12 di FastAPI sono stati eseguiti sulla
  CPU, i successivi sulla scheda grafica integrata (Intel Iris Xe, backend Vulkan di Ollama). Stesso modello
  e stessi parametri, ma il calcolo su GPU può dare numeri leggermente diversi: non è stato misurato se i
  verdetti cambiano. Il confine esatto tra CPU e GPU non è registrato nei file dei risultati (si può
  ricostruire dall'ordine di esecuzione). I tempi per caso non sono un confronto controllato CPU/GPU: i casi
  sono diversi.
- **Versione di Ollama.** 0.40.22.
- **Richieste bloccate su Qwen.** Su Flask 00107, 00090 e 00016, su FastAPI 00118 e 00026 sono rimasti
  fermi per decine di minuti e sono finiti con `The server could not be reached`. Nel log di Ollama le
  richieste risultano `POST ... 500` dopo esattamente 10 minuti: la lettura più probabile
  è un modello che non smette di generare, con il client che rinuncia dopo 10 minuti e ritenta. Non centra nulla la sospensione del portatile. Questi casi sono stati archiviati in
  `results/archivio/` e rieseguiti una volta, come per gli errori dell'ambiente di Gemini; ma se la causa è
  il modello e non l'ambiente, il rilancio dà a Qwen una seconda possibilità che gli altri casi non hanno.
  L'effetto misurato è piccolo: su Flask il rilancio di 00016 ha portato lo Score da +45,0 a +43,3 (gli
  altri due non sono stati misurati); su FastAPI i due rilanci hanno aggiunto un vero positivo e un falso
  positivo, con Score invariato a +36,7. Il timeout per tentativo è rimasto di 45 minuti.
- **Analisi dei casi.** Le 12 schede coprono tutti gli 11 errori del giro 1 su Flask, più il
  caso 00035, dove Gemini ha il verdetto giusto ma un'affermazione falsa. Non coprono gli errori
  dell'intero campione né quelli di FastAPI. In una ripetizione alcuni verdetti cambiano (per
  esempio 00010): una scheda descrive ciò che è successo in una esecuzione.
- **Ambiente.** Windows con PowerShell 5.1. Vulnhuntr richiede Python 3.10 per la libreria
  `parso` (0.8.0, senza grammatica per Python 3.11), quindi gira in un ambiente separato da
  quello di Semgrep.