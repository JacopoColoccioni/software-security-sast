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