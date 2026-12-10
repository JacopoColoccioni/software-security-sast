# Limiti dello studio

Cosa non si può concludere da questi risultati, e perché.

## Il benchmark
- **Codice sintetico.** I casi sono file piccoli, con un solo punto di ingresso e controlli
  evidenti (un filtro con `re.fullmatch`, una query parametrizzata). Un cercatore di pattern
  come Semgrep è penalizzato più di quanto lo sarebbe su codice reale, e un modello che
  ragiona sul codice è favorito. I punteggi non vanno estesi al codice di produzione.
- **Un solo benchmark e una sola versione** (BenchProctor 2026.12.01, commit 1861ecb). Una
  seconda suite (FastAPI) è stata usata per verificare che Semgrep non dipenda dal
  framework; per i modelli linguistici vedi la sezione dedicata del README.

## Il campione
- **6 categorie su 18**, scelte perché Vulnhuntr cerca solo 7 classi di vulnerabilità. Il
  campione definito dall'ambito di uno strumento può favorirlo. L'analisi di sensibilità
  (4 categorie, senza pathtraver e ssrf, dove Semgrep non rileva nulla) mostra che il
  vantaggio di Gemini su Semgrep non dipende da questa scelta, ma resta una scelta.
- **Qwen solo su 12 casi** (1 giro di 12): circa 21 minuti a caso su CPU, circa 40 ore per i
  120. Il confronto a tre vale solo su quei 12 casi, dove la differenza tra Gemini e Qwen è di un solo caso (6 contro 5 veri positivi): non è distinguibile dal rumore di una ripetizione, che per Gemini ha cambiato 13 verdetti su 120.

## Le misure
- **Poche esecuzioni.** Semgrep è deterministico. Gemini è stato eseguito due volte: il
  punteggio varia di 1,7 punti (+60,0 e +58,3) ma circa l'11% dei verdetti dei singoli
  casi cambia da una corsa all'altra. Qwen è stato eseguito una volta.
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
  non è nel formato atteso, senza ritentare: il caso conta come "nessun rilevamento" ed è
  riportato a parte (3-4 casi su 120 per esecuzione).
- **Semgrep CE con regole della community** (non Pro, nessuna analisi inter-file con
  taint tracking): non si può estendere il risultato alla versione commerciale. Il SARIF
  grezzo non è pubblicato per la licenza delle regole.

## Il processo
- **Scostamenti dal metodo.** Il caso 00031 (Gemini) è stato rieseguito dopo un problema di
  ambiente (versione di Python usata dal sottoprocesso). Nella ripetizione, 21 esecuzioni
  interrotte da errori del servizio (19 con 503, un timeout, una interrotta a mano) sono state
  rifatte; i log dei tentativi sono in `results/archivio/`. Gli errori `Validation failed`
  non sono stati rieseguiti.
- **Analisi dei casi.** Le 12 schede coprono tutti gli 11 errori del giro 1, più un caso (00035) in cui Gemini ha il verdetto giusto ma un'affermazione falsa, non gli errori
  dell'intero campione. In una ripetizione alcuni verdetti cambiano (per esempio 00010):
  una scheda descrive ciò che è successo in una esecuzione.
- **Ambiente.** Windows con PowerShell 5.1. Vulnhuntr richiede Python 3.10 per la libreria
  `parso` (0.8.0, senza grammatica per Python 3.11), quindi gira in un ambiente separato da
  quello di Semgrep.