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
- Ipotesi da verificare nell'analisi manuale: le regole segnalano la funzione pericolosa a prescindere dalla sanitizzazione; Semgrep CE non segue il flusso tra funzioni e file.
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