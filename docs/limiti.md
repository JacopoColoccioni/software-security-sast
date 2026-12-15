# Limiti dello studio

Cosa non si può concludere da questi risultati, e perché.

## Il benchmark
- **Codice sintetico.** I casi sono file piccoli, con un solo punto di ingresso e controlli
  evidenti (un filtro con `re.fullmatch`, una query parametrizzata). Un cercatore di pattern
  come Semgrep è penalizzato più di quanto lo sarebbe su codice reale, e un modello che
  ragiona sul codice è favorito. I punteggi non vanno estesi al codice di produzione.
- **Un solo benchmark e una sola versione** (BenchProctor 2026.12.01, commit 1861ecb). Una
  seconda suite (FastAPI) è stata usata per Semgrep (360 casi), Gemini (120 casi) e Qwen
  (12 casi). Le altre cartelle del benchmark (Django e le versioni legacy) non sono state provate.

## Il campione
- **6 categorie su 18**, scelte perché Vulnhuntr cerca solo 7 classi di vulnerabilità. Il
  campione definito dall'ambito di uno strumento può favorirlo. L'analisi di sensibilità su
  Flask (4 categorie, senza pathtraver e ssrf, dove Semgrep non rileva nulla) mostra che il
  vantaggio di Gemini su Semgrep non dipende da questa scelta, ma resta una scelta.
- **Qwen solo su 12 casi per framework** (1 giro di 12 su Flask e 1 su FastAPI): circa 21
  minuti a caso su CPU in Flask (circa 8 in FastAPI), circa 40 ore per i 120 casi di Flask.
  Il confronto a tre vale solo su quei 12 casi, dove la differenza tra Gemini e Qwen è di un
  solo caso in Flask (6 contro 5 veri positivi) e nulla in FastAPI (stesso Score): non è
  distinguibile dal rumore di una ripetizione, che per Gemini ha cambiato 13 verdetti su 120.

## Quanto fidarsi dei numeri
- **Peso di un caso.** Sui 120 casi (60 vulnerabili e 60 sicuri) un caso sposta lo Score di
  1,7 punti; su 12 casi (6 e 6) di 16,7 punti; in una singola categoria (10 e 10) di 10 punti.
- **Gemini contro Qwen (12 casi).** La differenza è di un caso in Flask e nulla in FastAPI:
  non permette di dire quale dei due sia migliore.
- **Gemini contro Semgrep (120 casi).** La distanza è tra 51,6 e 53,3 punti, l'effetto di circa trenta casi, ben più dei 1,7 punti di scarto tra le due corse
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
- **Qwen su FastAPI: 12 casi, una corsa.** Due casi (00070 e 00116, entrambi sqli) sono finiti
  con `Validation failed` al secondo tentativo e contano come "nessun rilevamento", come per
  Flask: non sono stati rieseguiti, perché rifare solo i casi falliti avvantaggerebbe il modello.
  Erano anche i primi due della coda, quindi non si distingue un problema dei casi sqli da un
  avvio a freddo del modello.
- **Confidenza non calibrata.** Entrambi i modelli riportano confidenza 9-10 anche sui falsi
  positivi e sui rapporti "nessuna vulnerabilità", quindi la soglia (confidenza ≥ 7) non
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
- **Modelli piccoli e gratuiti.** Qwen3 4B quantizzato a 4 bit (CPU) e Gemini 3.1 Flash Lite
  (piano gratuito). Modelli più grandi potrebbero dare risultati diversi, e quote e modelli
  del piano gratuito possono cambiare nel tempo.
- **Errori di Vulnhuntr.** Si interrompe con `Validation failed` se la risposta del modello
  non è nel formato atteso; Vulnhuntr non riprova, il runner rilancia una volta. Un caso senza
  rapporto valido conta come "nessun rilevamento" ed è riportato a parte: 3-4 casi su 120 per
  corsa di Gemini su Flask, 0 su 120 con Gemini su FastAPI, 2 su 12 con Qwen su FastAPI.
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
- **Analisi dei casi.** Le 12 schede coprono tutti gli 11 errori del giro 1 su Flask, più il
  caso 00035, dove Gemini ha il verdetto giusto ma un'affermazione falsa. Non coprono gli errori
  dell'intero campione né quelli di FastAPI. In una ripetizione alcuni verdetti cambiano (per
  esempio 00010): una scheda descrive ciò che è successo in una esecuzione.
- **Ambiente.** Windows con PowerShell 5.1. Vulnhuntr richiede Python 3.10 per la libreria
  `parso` (0.8.0, senza grammatica per Python 3.11), quindi gira in un ambiente separato da
  quello di Semgrep.