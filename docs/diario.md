# Diario di lavoro

## 2026-12-04 – Ambiente
- Windows, PowerShell 5.1, Git 2.50, Python 3.11 (Semgrep) e 3.10.11 (Vulnhuntr).
- Hardware: 15,7 GB di RAM, scheda video Intel Iris Xe integrata, nessuna NVIDIA. I modelli locali girano solo su CPU.
- Benchmark: BenchProctor release 2026.12.01, commit 1861ecb, solo la cartella `flask` (sparse checkout).
- Regole Semgrep: semgrep-rules commit a5ad1714, cartella `python`.

## 2026-12-04 – Semgrep CE 1.188.0
- 361 file analizzati (360 casi + `app_runtime.py`), 371 regole eseguite, 232 segnalazioni.
- Campione di 120 casi (6 categorie): Score +6,7% (TPR 56,7%, FPR 50,0%).
- Comportamento osservato: `cmdi` e `codeinj` segnalano tutti i casi, anche i sicuri (FPR 100%); `pathtraver` e `ssrf` non producono segnalazioni; `sqli` e `xss` trovano 7 casi su 10 con falsi allarmi.
- Ipotesi da verificare nell'analisi manuale: le regole segnalano la funzione pericolosa a prescindere dalla sanitizzazione; l'analisi del flusso dei dati di Semgrep CE è limitata rispetto alla versione commerciale.
- File: `results/semgrep_sample120.txt`, `results/semgrep_full360.txt`, `scripts/run_semgrep.ps1`.

## 2026-12-04 – Ollama e scelta del modello
- Provato `qwen3.5:4b` (default: ragionamento attivo). Per una frase ha generato 790 token in 1 min 41 s; per rispondere "ok" ne ha generati 276 in 44 s. Velocità di generazione circa 9,7 token/s, `100% CPU`.
- Con `num_ctx` 16384 il modello occupa 3,7 GB.
- Decisione: ragionamento troppo lento su CPU, e non disattivabile in modo affidabile dall'interfaccia compatibile con OpenAI usata da Vulnhuntr. Si passa a `qwen3:4b-instruct-2507-q4_K_M` (senza ragionamento), con `num_ctx` 16384 (`config/Modelfile`).
- Test con `qwen-vuln` (instruct, senza ragionamento): lettura del prompt ~49 token/s, scrittura ~10 token/s, 100% CPU, 5,1 GB di RAM. Su `benchmark_test_00001.py` (caso sicuro, input validato con lista chiusa) ha risposto "vulnerabile" (command injection): falso positivo.

## 2026-12-04 – Prova di Vulnhuntr con Qwen (`-l gpt`, 3 file)
- `case_00020` (cmdi, vulnerabile): RCE, conf. 10, 2 chiamate, 5 min 57 s. Corretto.
- `case_00067` (sqli, vulnerabile): analisi iniziale SQLI conf. 10 (corretto); l'approfondimento è fallito (`Validation failed`: il modello ha restituito solo `scratchpad`). Vulnhuntr non riprova e termina. 6 min 08 s.
- `case_00001` (cmdi, sicuro): analisi iniziale RCE conf. 10 (falso allarme); l'approfondimento conclude "nessuna vulnerabilità" (elenco vuoto, ma conf. 10: la sola confidenza non basta). 8 min 30 s.
- Stima: 6-8 min a file, 12-16 ore per 120 casi.
- Regole fissate prima delle esecuzioni complete: (1) verdetto = ultimo rapporto valido, rilevamento se `vulnerability_types` non vuoto e confidenza >= 7; (2) in caso di blocco si rilancia una volta, poi si conta come errore (riportato a parte).

## 2026-12-04 – Decisione sul campione per Qwen
- Tempi misurati: 6-8 min a file su CPU, 120 casi = 12-16 ore: non sostenibile.
- Qwen viene eseguito a "giri" bilanciati da 12 casi (`config/case_order.csv`, generato da `scripts/select_cases.py`), con ordine fissato prima dei risultati. Si completano solo i giri che il tempo consente; analisi qualitativa dei casi. Semgrep e Gemini restano sui 120 casi.

## 2026-12-05 – Limiti Gemini (livello gratuito, da AI Studio)
- gemini-3.1-flash-lite: RPM = 15, TPM = 250k, RPD = 500
- gemini-2.5-flash-lite: RPM = 10, TPM = 250k, RPD = 20
- Stima: 120 casi = circa 250-400 richieste, entro il limite giornaliero di 500 del modello 3.1. Il modello 2.5 (20 al giorno) non e' usabile per le analisi. Limiti non garantiti da Google, letti il 2026-12-05.

## 2026-12-05 – Prova di Vulnhuntr con Gemini (gemini-3.1-flash-lite, `-l gpt`, 3 file)
- `case_00020`: RCE conf. 10, 2 chiamate, 36 s (corretto). `case_00067`: SQLI conf. 9->10, 2 chiamate, 7 s (corretto). `case_00001` (sicuro): nessuna vulnerabilita', 1 chiamata, 10 s (corretto; conf. 10 con elenco vuoto).
- Circa 40-50 volte piu' veloce di Qwen locale; circa 1,7 chiamate a file: 120 casi = ~200 richieste, entro il limite di 500 al giorno.

## 2026-12-05 – Vulnhuntr con Gemini su 120 casi
- Script `scripts/run_vulnhuntr.py`: per ogni caso crea una cartella isolata (solo il caso con nome neutro + `app_runtime.py`), lancia Vulnhuntr (`-l gpt`, gemini-3.1-flash-lite), salva output e log; se Vulnhuntr termina con errore rilancia una volta, poi conta il caso come errore; riprende saltando i casi completati.
- Esecuzione: 120 casi, 22,8 minuti di calcolo (221 chiamate valide). 116 completati (113 al primo tentativo; 3 al secondo: 00015, 00174, 00233); 4 errori dopo due tentativi: 00031, 00196, 00306, 00341. Nessuna attesa per limiti di richieste.
- Cause degli errori: 00196, 00306, 00341 = `LLMError: Validation failed` (risposta del modello in formato non valido; Vulnhuntr non riprova). 00031 = `NotImplementedError: Python version 3.11 is currently not supported` (libreria parso, usata da Vulnhuntr, non supporta Python 3.11). Ipotesi: Vulnhuntr ha usato l'ambiente 3.11 di Semgrep attivo nel terminale; non riprodotta in laboratorio.
- Convertitore `scripts/vulnhuntr_to_sarif.py`. Regole fissate prima dei risultati: per ogni tipo indicato dall'analisi iniziale si considera l'ultimo rapporto valido (approfondimento se c'e', altrimenti iniziale); rilevamento solo se l'elenco delle vulnerabilita' non e' vuoto e la confidenza >= 7; caso senza rapporto valido = nessun rilevamento, contato a parte. CWE: SQLI 89, XSS 79, SSRF 918, LFI/AFO 22, RCE 78 e 94 (Vulnhuntr non distingue command e code injection: precisione di nome 0,5 su cmdi e codeinj, non influisce sul punteggio).
- Punteggi sui 120 casi (prima del rilancio di 00031): TPR 98,3% (59/60), FPR 38,3% (23/60), Score +60,0%. 82 casi con almeno un rilevamento, 2 casi senza alcun rapporto valido. Precisione di nome 0,831. Stessa selezione, Semgrep: TPR 56,7%, FPR 50,0%, Score +6,7%.

| Categoria | TP | FP | FN | TN | Score |
|---|---|---|---|---|---|
| cmdi | 10 | 0 | 0 | 10 | +100% |
| codeinj | 10 | 1 | 0 | 9 | +90% |
| pathtraver | 10 | 7 | 0 | 3 | +30% |
| sqli | 9 | 3 | 1 | 7 | +60% |
| ssrf | 10 | 6 | 0 | 4 | +40% |
| xss | 10 | 6 | 0 | 4 | +40% |

- Limiti: una sola esecuzione per configurazione (output non deterministico), casi sintetici, 6 categorie scelte tra quelle che Vulnhuntr sa cercare (favoriscono Vulnhuntr).

## 2026-12-07 – Vulnhuntr con Qwen (qwen-vuln, giro 1, 12 casi)
- 12 casi completati. Due hanno richiesto il secondo tentativo: 00083 (errore al primo tentativo, causa non salvata) e 00012 (primo tentativo scaduto dopo 45 minuti).
- Durate (secondi): 00067: 470; 00025: 640; 00020: 778; 00001: 1534; 00057: 620; 00083: 2865 (due tentativi); 00026: 505; 00059: 859; 00035: 827; 00012: 3455 (due tentativi); 00009: 2130; 00010: 600. Totale circa 4 ore e 15 minuti (circa 21 minuti a caso).
- Correzione della stima: la stima di 6-8 minuti a file veniva da 3 casi semplici. Con 21 minuti a caso, 120 casi richiederebbero circa 40 ore: conferma la scelta di eseguire Qwen solo su giri bilanciati.

## 2026-12-07 – Confronto sui 12 casi del giro 1 (stessi casi per tutti)
- File: `config/key_giro1.csv` (copia del CSV del benchmark ristretta ai 12 casi), `results/confronto_giro1_*.txt`, `results/confronto_giro1_casi.csv`.
- Semgrep: TP 3, FP 3, FN 3, TN 3, TPR 50,0%, FPR 50,0%, Score +0,0%.
- Gemini: TP 6, FP 2, FN 0, TN 4, TPR 100%, FPR 33,3%, Score +66,7%.
- Qwen: TP 5, FP 2, FN 1, TN 4, TPR 83,3%, FPR 33,3%, Score +50,0%. 12 casi senza errori finali, 22 chiamate valide, 254,7 minuti.
- Nota: con 12 casi (6 vulnerabili, 6 sicuri) ogni caso pesa circa 17 punti percentuali. La differenza tra Gemini e Qwen e' di un solo caso: valori indicativi, da leggere caso per caso.

## 2026-12-09 – Correzione dell'ambiente di Vulnhuntr e rilancio di 00031
- Modifica a `scripts/run_vulnhuntr.py`: Vulnhuntr viene lanciato con il proprio ambiente (VIRTUAL_ENV e PATH del venv Python 3.10), non con quello attivo nel terminale; stdout e stderr salvati per ogni tentativo.
- Caso 00031 rilanciato dopo la modifica (cartella originale con l'errore in `results/archivio/gemini_case_00031_errore_ambiente`). Esito: ok (54 s). La causa dell'errore va quindi attribuita all'ambiente di esecuzione e non al modello.
- Punteggi di Gemini sui 120 casi dopo il rilancio: TPR 98,3%, FPR 38,3%, Score +60,0% (invariati). Il caso 00031 ora ha un rapporto valido, ma non modifica nessuna delle classificazioni.

## 2026-12-09 – Falsi negativi di Semgrep in parte dovuti allo scoring
Per i casi 00009 e 00035 Semgrep ha segnalato la riga corretta, ma con una regola la cui CWE
non è quella attesa dal benchmark: `dynamic-urllib-use-detected` dichiara CWE-939 (atteso 918,
SSRF) e `render-template-string` dichiara CWE-96 (atteso 79, XSS). Lo scorer in modalità `cwe`
non conta queste rilevazioni, quindi risultano falsi negativi. Semgrep ha guardato il punto
giusto con l'etichetta sbagliata: il falso negativo è quindi in parte un effetto dello scoring
e non solo dello strumento. Da riportare anche tra i limiti. Il caso 00026 resta un falso
negativo pieno: nessuna regola è scattata.

## 2026-12-09 – Analisi di sensibilità sul campione

Domanda: il campione (6 categorie scelte in base a Vulnhuntr) favorisce Vulnhuntr perché
Semgrep è cieco su pathtraver e ssrf? Ho rifatto il punteggio sulle sole 4 categorie
sqli, xss, cmdi, codeinj, senza chiamare alcuna API (stesso SARIF, `--categories`).

| Insieme | Strumento | TP/FP/FN/TN | TPR | FPR | Score |
|---|---|---|---|---|---|
| 6 categorie | Semgrep | 34/30/26/30 | 56,7% | 50,0% | +6,7 |
| 6 categorie | Gemini | 59/23/1/37 | 98,3% | 38,3% | +60,0 |
| 4 categorie | Semgrep | 34/30/6/10 | 85,0% | 75,0% | +10,0 |
| 4 categorie | Gemini | 39/10/1/30 | 97,5% | 25,0% | +72,5 |

Per differenza, su pathtraver e ssrf Gemini ottiene TP 20, FP 13, FN 0, TN 7 (TPR 100%,
FPR 65%, Score +35), mentre Semgrep ottiene 0 (cieco). Togliendo le due categorie la
differenza tra i due strumenti passa da 53,3 a 62,5 punti: la scelta del campione non
gonfia il vantaggio di Gemini. Limite: Gemini è stato eseguito una sola volta.

## 2026-12-09 – Semgrep su un secondo framework (FastAPI)

Stesso procedimento della suite Flask, stesso commit del benchmark, cartella `fastapi`
(360 casi). Un SARIF per cartella, come richiesto dallo scorer.

| Insieme | TP/FP/FN/TN | TPR | FPR | Score |
|---|---|---|---|---|
| 360 casi | 50/36/130/144 | 27,8% | 20,0% | +7,8 |
| 120 casi (6 categorie) | 36/32/24/28 | 60,0% | 53,3% | +6,7 |

Per confronto, Flask: 28,9% / 18,9% / +10,0 sui 360 e 56,7% / 50,0% / +6,7 sul campione.

Confronto per categoria: sqli, cmdi, codeinj, deserial, weakcipher, xxe e le 10 categorie
con rilevazioni nulle danno gli stessi conteggi in entrambe le suite. Differenze: in
`securecookie` Semgrep passa da 4 TP (TPR 40%) a 0 con FastAPI (probabilmente le regole sui
cookie sono scritte per l'API di Flask; non verificato), e in `xss` da 7/6/3/4 a 9/8/1/2
(stesso Score +10).

Conclusione: sul campione il punteggio di Semgrep è lo stesso (+6,7), ma i conteggi cambiano per
xss (9/8/1/2 contro 7/6/3/4, stesso Score +10); la differenza maggiore, securecookie, è fuori
dal campione. Una dipendenza dal framework esiste, anche se piccola sulle categorie del campione.
Limite: due sole suite, singola esecuzione (Semgrep è deterministico).

## 2026-12-09 – Test di ripetibilità (Gemini, 120 casi, seconda esecuzione)

Stesso modello, stessi casi, stesse regole di verdetto. La seconda corsa ha richiesto
un'integrazione: 21 casi (19 con errore 503 di Google, 1 timeout nel 00196, 1 interrotto a mano
nel 00238) sono stati spostati in `results/archivio/gemini_rip1_errori_infrastruttura` e
rieseguiti (errori del servizio, non del modello: scostamento dal metodo, da dichiarare). Gli
errori `Validation failed` di Vulnhuntr sono stati lasciati come errori.

| Esecuzione | TP/FP/FN/TN | TPR | FPR | Score |
|---|---|---|---|---|
| Prima | 59/23/1/37 | 98,3% | 38,3% | +60,0 |
| Seconda | 59/24/1/36 | 98,3% | 40,0% | +58,3 |

Verdetto identico in 107 casi su 120 (89,2%). Cambiati 13: 5 FP→TN, 6 TN→FP (concentrati in
ssrf e pathtraver), 00200 TP→FN e 00341 FN→TP (errori di Vulnhuntr). Le oscillazioni
si compensano: il punteggio varia di 1,7 punti, i verdetti dei singoli casi di circa l'11%.
Limite: due sole esecuzioni.

## 2026-12-10 – Gemini su FastAPI

Stesso metodo del campione Flask (6 categorie, 120 casi, gemini-3.1-flash-lite, confidenza ≥ 7).
Dalla tarda mattinata al pomeriggio il servizio ha risposto con 503 "high demand" a quasi tutte
le richieste di Vulnhuntr (una prova diretta con una richiesta minima dava 200; Gemini 3.5 Flash
Lite rispondeva): in circa quattro ore è stato completato un solo caso. Verso le 21 il servizio
è tornato regolare e la corsa è stata rifatta da zero (cartella `gemini_fastapi` cancellata e
ricreata; il caso completato in precedenza è stato rieseguito).

| Strumento | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| Gemini FastAPI | 60 | 25 | 0 | 35 | 100,0% | 41,7% | +58,3 |
| Semgrep FastAPI | 36 | 32 | 24 | 28 | 60,0% | 53,3% | +6,7 |

Cinque casi hanno richiesto il secondo tentativo (00070, 00241, 00282, 00346, 00353); nessuno
è rimasto in errore. Lo Score di Gemini (+58,3) cade nell'intervallo delle due corse su Flask
(+58,3 e +60,0). Su ssrf Gemini segnala tutti e 10 i casi sicuri (Score 0 in quella categoria),
contro 6-7 su 10 in Flask: con una sola corsa non si distingue un effetto del framework dal
rumore. Non è stata fatta una seconda corsa su FastAPI.

## 2026-12-11 – Qwen su FastAPI e confronto sui 12 casi

Primo giro (12 casi, 1 vulnerabile e 1 sicuro per categoria) di Qwen3 4B su FastAPI, con lo stesso
metodo di Flask. 10 casi hanno dato un rapporto valido al primo tentativo; 2 (00070 e 00116, entrambi
sqli) sono finiti con `Validation failed` al secondo tentativo e contano come "nessun rilevamento".
Non sono stati rieseguiti, come per i casi analoghi di Flask. Sono anche i primi due della coda, quindi
categoria e posizione sono sovrapposte: non si distingue un problema dei casi sqli con SQLAlchemy da
un avvio a freddo del modello. Tempo totale 92 minuti.

| Strumento | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| Semgrep | 4 | 3 | 2 | 3 | 66,7% | 50,0% | +16,7 |
| Gemini | 6 | 2 | 0 | 4 | 100,0% | 33,3% | +66,7 |
| Qwen | 5 | 1 | 1 | 5 | 83,3% | 16,7% | +66,7 |

Su Flask gli stessi 12 casi avevano dato Semgrep 0,0, Gemini +66,7, Qwen +50,0. Con 12 casi un caso
vale 16,7 punti, quindi la parità tra Gemini e Qwen su FastAPI non è distinguibile dal rumore.

## 2026-12-11 – Ripetizione di Gemini su FastAPI: non eseguita

Tentata la mattina dell'11 dicembre, interrotta subito per errori di limite/servizio
dell'API. Non è stata ripresa; nessun dato di quella corsa è stato usato.