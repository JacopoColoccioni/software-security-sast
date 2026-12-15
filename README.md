# Software Security – Analisi SAST su BenchProctor (Python)

Confronto tra tre configurazioni di analisi statica della sicurezza su codice Python vulnerabile
(benchmark **BenchProctor**, release 2026.12.01, framework **Flask** e **FastAPI**):

1. **Semgrep CE** con le regole della community;
2. **Vulnhuntr + Qwen** (modello locale via Ollama, solo CPU);
3. **Vulnhuntr + Gemini** (API gratuita di Google).

Il benchmark contiene casi con la soluzione nota (metà vulnerabili, metà sicuri), quindi ogni
strumento riceve un voto: **Score = TPR − FPR**, cioè la percentuale di difetti veri trovati meno la
percentuale di casi sicuri segnalati per errore. Lavoro svolto tra il 4 e l'11 dicembre 2026.

## Risultati in sintesi

Campione di **120 casi** (6 categorie: sqli, xss, cmdi, codeinj, pathtraver, ssrf), le categorie che
Vulnhuntr sa cercare. Qwen non è stato eseguito su tutti i 120 casi (vedi sotto).

| Strumento | Framework | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|---|
| Semgrep | Flask | 34 | 30 | 26 | 30 | 56,7% | 50,0% | +6,7 |
| Semgrep | FastAPI | 36 | 32 | 24 | 28 | 60,0% | 53,3% | +6,7 |
| Vulnhuntr + Gemini (corsa 1) | Flask | 59 | 23 | 1 | 37 | 98,3% | 38,3% | +60,0 |
| Vulnhuntr + Gemini (corsa 2) | Flask | 59 | 24 | 1 | 36 | 98,3% | 40,0% | +58,3 |
| Vulnhuntr + Gemini | FastAPI | 60 | 25 | 0 | 35 | 100,0% | 41,7% | +58,3 |

Cosa se ne ricava:

- **Gemini supera Semgrep di circa 50 punti di Score**, su due framework e anche rifacendo la corsa.
  Con 120 casi quella differenza è molto più grande del rumore osservato.
- **Semgrep segnala la funzione pericolosa, non il pericolo.** In `cmdi` e `codeinj` segnala tutti
  i casi, anche quelli resi sicuri da un controllo (FPR 100%); su `pathtraver` e `ssrf` non produce
  rilevazioni valide per lo scorer.
- **I due approcci si completano.** Sulle categorie che Vulnhuntr non cerca (per esempio `deserial`,
  `securecookie`, `weakcipher`) Semgrep ottiene punteggi positivi (+70, +40, +40 su Flask).
- **I modelli linguistici hanno difetti propri:** propongono attacchi che il codice in realtà blocca,
  dichiarano sempre confidenza 9-10 (anche quando sbagliano), non sono deterministici (circa l'11%
  dei verdetti cambia tra due corse) e a volte rispondono in un formato che Vulnhuntr non accetta.
- **Non si può dire quale tra Gemini e Qwen sia migliore:** Qwen è stato eseguito solo su 12 casi
  per framework, e con 12 casi un singolo caso vale 16,7 punti.

I limiti completi sono in [`docs/limiti.md`](docs/limiti.md); leggili prima di citare i numeri.

## Cosa è stato fatto

### Benchmark e punteggio

BenchProctor ha 18 categorie di vulnerabilità × 20 casi (10 vulnerabili e 10 sicuri) per ciascuna
cartella (framework). Sono state usate `flask` e `fastapi` (commit `1861ecb`); le altre cartelle
(Django e versioni legacy) non sono state provate. Il punteggio è calcolato dallo scorer del benchmark
(`score_sarif.py`, modalità `cwe`): una rilevazione conta solo se la CWE coincide con quella attesa.

### Semgrep

Semgrep CE 1.188.0 con le regole `python` di `semgrep-rules`, eseguito su tutti i **360 casi** di ogni
framework. Risultati: Flask 28,9% / 18,9% / Score +10,0; FastAPI 27,8% / 20,0% / Score +7,8.
Tabella per categoria in [`docs/copertura.md`](docs/copertura.md).

### Vulnhuntr con Gemini e Qwen

Vulnhuntr 0.1.0 analizza un file alla volta con un modello linguistico, in due passi (analisi iniziale e
approfondimento per ogni tipo di vulnerabilità). Il modello è stato scelto con `-l gpt`, che usa
un'interfaccia compatibile con OpenAI: per Gemini punta all'endpoint di Google, per Qwen a Ollama in
locale. Il programma `scripts/run_vulnhuntr.py` lancia Vulnhuntr su ogni caso in una cartella isolata,
salva gli output, rilancia **una volta** un caso se termina con errore e riprende saltando i casi già
completati.

**Regole del verdetto, fissate prima di vedere i risultati:**

- per ogni tipo indicato dall'analisi iniziale si considera l'**ultimo rapporto valido**;
- un caso è "rilevato" se l'elenco delle vulnerabilità non è vuoto e la **confidenza è ≥ 7**;
- un caso senza alcun rapporto valido conta come "nessun rilevamento" ed è riportato a parte;
- CWE: SQLI→89, XSS→79, SSRF→918, LFI e AFO→22, RCE→78 e 94, IDOR→639.

**Campione.** Vulnhuntr cerca solo 7 classi (SQLI, XSS, SSRF, LFI, AFO, RCE, IDOR), che corrispondono a
6 categorie del benchmark: 120 casi per framework. Qwen su CPU impiega circa 21 minuti a caso in Flask:
l'esecuzione è stata limitata a **un giro bilanciato di 12 casi** (1 vulnerabile e 1 sicuro per categoria),
con ordine fissato in anticipo (`config/case_order*.csv`).

### Risultati per categoria (120 casi, Score)

| Categoria | Semgrep (Flask) | Gemini (Flask, corsa 1) | Semgrep (FastAPI) | Gemini (FastAPI) |
|---|---|---|---|---|
| sqli | +30 | +60 | +30 | +60 |
| xss | +10 | +40 | +10 | +60 |
| cmdi | 0 | +100 | 0 | +90 |
| codeinj | 0 | +90 | 0 | +100 |
| pathtraver | 0 | +30 | 0 | +40 |
| ssrf | 0 | +40 | 0 | 0 |

Con 20 casi per categoria, un caso vale 10 punti: le differenze tra categorie e tra framework
(per esempio ssrf) vanno lette con cautela.

### Confronto a tre sul primo giro (12 casi)

| Strumento | Framework | TP | FP | FN | TN | Score |
|---|---|---|---|---|---|---|
| Semgrep | Flask | 3 | 3 | 3 | 3 | 0,0 |
| Gemini | Flask | 6 | 2 | 0 | 4 | +66,7 |
| Qwen | Flask | 5 | 2 | 1 | 4 | +50,0 |
| Semgrep | FastAPI | 4 | 3 | 2 | 3 | +16,7 |
| Gemini | FastAPI | 6 | 2 | 0 | 4 | +66,7 |
| Qwen | FastAPI | 5 | 1 | 1 | 5 | +66,7 |

Su FastAPI due casi di Qwen (00070 e 00116, entrambi sqli) sono finiti con `Validation failed` al secondo
tentativo e contano come "nessun rilevamento", come previsto dalle regole del verdetto. Un caso pesa
16,7 punti: la differenza tra Gemini e Qwen è di zero o di un solo caso e **non è interpretabile**.

### Ripetibilità e sensibilità del campione

- **Ripetibilità (Gemini, Flask, 120 casi).** Verdetto identico in 107 casi su 120 (89,2%); 13 cambiano
  (concentrati in ssrf e pathtraver) e si compensano: Score da +60,0 a +58,3. Una ripetizione su FastAPI
  è stata tentata e non è stata eseguita.
- **Sensibilità.** Togliendo `pathtraver` e `ssrf` (dove Semgrep non rileva nulla), la differenza tra
  Gemini (+72,5) e Semgrep (+10,0) sale da 53,3 a 62,5 punti: il vantaggio di Gemini non dipende da
  questa scelta del campione.

### Analisi dei casi sbagliati

[`docs/analisi_casi.md`](docs/analisi_casi.md) contiene 12 schede (tutti gli 11 errori del primo giro su
Flask più un caso con affermazione falsa): cosa ha detto lo strumento, cosa fa davvero il codice, perché
sbaglia. Tre schemi ricorrenti:

- **Semgrep** segnala l'API pericolosa a prescindere dalla sanitizzazione (`subprocess`, `exec`,
  formattazione HTML), e in due casi (00009, 00035) ha segnalato la riga giusta con una CWE diversa da
  quella attesa, quindi il falso negativo è in parte un effetto dello scoring.
- **I modelli** costruiscono un PoC che il controllo nel codice blocca (per esempio Gemini su 00010),
  oppure aggiungono affermazioni false a un rilevamento giusto (00035: RCE inesistente).
- **Qwen** non riconosce operazioni non ovvie (cancellazione di file, 00026) e dichiara confidenza 10
  anche sul "nessuna vulnerabilità" sbagliato.

## Versioni usate

| Componente | Versione |
|---|---|
| Benchmark | BenchProctor release 2026.12.01, commit `1861ecbdf1d70f8f0d09174bf05c34b088499c39` (cartelle `flask` e `fastapi`) |
| Semgrep CE | 1.188.0 (Python 3.11.5) |
| Regole Semgrep | repository `semgrep-rules`, commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, cartella `python` |
| Vulnhuntr | 0.1.0, commit `ead88c5` (Python 3.10.11; jedi 0.18.0, parso 0.8.0, openai 1.109.1, pydantic 2.14.4) |
| Ollama | 0.40.21 |
| Modello locale | `qwen3:4b-instruct-2507-q4_K_M` (variante `qwen-vuln` con contesto 16384, `config/Modelfile`) |
| Modello Gemini | `gemini-3.1-flash-lite`, piano gratuito (limiti letti il 2026-12-05: 15 richieste/minuto, 500/giorno) |
| Git | 2.50.0 (Windows) |
| Sistema | Windows, PowerShell 5.1, 15,7 GB di RAM, nessuna GPU dedicata (modelli locali solo su CPU) |

Vulnhuntr richiede Python 3.10 (la libreria `parso` 0.8.0 non supporta 3.11), quindi gira in un ambiente
virtuale separato da quello di Semgrep. L'elenco esatto dei pacchetti dei due ambienti è in
`config/requirements-semgrep-freeze.txt` e `config/requirements-vulnhuntr-freeze.txt`.

## Come ripetere il lavoro

Tutti i comandi sono PowerShell, dalla radice del progetto.

**1. Ambienti.**

```powershell
python -m venv .venv-semgrep
.\.venv-semgrep\Scripts\python.exe -m pip install -r config\requirements-semgrep-freeze.txt
py -3.10 -m venv .venv-vulnhuntr
.\.venv-vulnhuntr\Scripts\python.exe -m pip install -r config\requirements-vulnhuntr-freeze.txt
```

**2. Benchmark e regole** (la cartella `external/` non è nel repository):

```powershell
git clone --filter=blob:none --no-checkout https://github.com/TheAuditorTool/BenchProctor.git external\BenchProctor
git -C external\BenchProctor sparse-checkout set Benchmarks/standalone/python/flask Benchmarks/standalone/python/fastapi
git -C external\BenchProctor checkout 1861ecbdf1d70f8f0d09174bf05c34b088499c39
git clone https://github.com/semgrep/semgrep-rules.git external\semgrep-rules
git -C external\semgrep-rules checkout a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
```

**3. Semgrep** (script `scripts\run_semgrep.ps1`; scrive il SARIF grezzo in `results\raw\`, che Git ignora):

```powershell
.\scripts\run_semgrep.ps1
```

**4. Punteggio di Semgrep:**

```powershell
$env:PYTHONIOENCODING = "utf-8"
$py  = ".\.venv-semgrep\Scripts\python.exe"
$bp  = "external\BenchProctor\Benchmarks\standalone\python"
$sc  = "$bp\score_sarif.py"
$key = "$bp\flask\expectedresults-2026.12.01.csv"
$cat = "sqli,cmdi,codeinj,pathtraver,xss,ssrf"
& $py $sc results\raw\semgrep.sarif $key --categories $cat
```

**5. Modello locale (Qwen):**

```powershell
ollama pull qwen3:4b-instruct-2507-q4_K_M
ollama create qwen-vuln -f config\Modelfile
```

**6. Vulnhuntr con Gemini.** La chiave API **non** è nel repository: si crea in Google AI Studio e si
imposta nella sessione, senza stamparla e senza scriverla in nessun file.

```powershell
$s = Read-Host "Chiave Gemini" -AsSecureString
$env:OPENAI_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
& $py scripts\run_vulnhuntr.py --provider gemini --rounds 10
& $py scripts\vulnhuntr_to_sarif.py --provider gemini
& $py $sc results\sarif\vulnhuntr_gemini.sarif $key --categories $cat
```

Il runner si può interrompere con Ctrl+C e rilanciare con lo stesso comando: salta i casi completati.
Se Google risponde 503 o 429, il runner aspetta e riprova; se si arrende, rilancia più tardi.

**7. Vulnhuntr con Qwen** (un giro da 12 casi; circa 4 ore su CPU in Flask):

```powershell
& $py scripts\run_vulnhuntr.py --provider qwen --rounds 1
& $py scripts\vulnhuntr_to_sarif.py --provider qwen
```

**8. FastAPI.** Stessi passi con un altro elenco di casi, un'altra cartella di lavoro e un altro nome
per i risultati (i numeri dei casi si ripetono tra i framework):

```powershell
$keyf = "$bp\fastapi\expectedresults-2026.12.01.csv"
& $py scripts\run_vulnhuntr.py --provider gemini --rounds 10 --nome-run gemini_fastapi --order config\case_order_fastapi.csv --source $bp\fastapi\testcode --work-dir work\cases_fastapi
& $py scripts\vulnhuntr_to_sarif.py --provider gemini --runs results\runs\gemini_fastapi --out-sarif results\sarif\vulnhuntr_gemini_fastapi.sarif --out-csv results\vulnhuntr_gemini_fastapi_casi.csv
& $py $sc results\sarif\vulnhuntr_gemini_fastapi.sarif $keyf --categories $cat
```

**9. Dettaglio per caso** (giusto o sbagliato, per ogni caso):

```powershell
& $py scripts\dettagli_caso.py $sc results\sarif\vulnhuntr_gemini.sarif $key results\dettagli_120_gemini_run1.csv $cat
```

## Struttura del repository

| Percorso | Contenuto |
|---|---|
| `scripts/` | Programmi: `run_semgrep.ps1`, `select_cases.py` (ordine dei casi), `subset_key.py` (soluzione ristretta a un sottoinsieme), `run_vulnhuntr.py` (esecuzione di Vulnhuntr), `vulnhuntr_to_sarif.py` (conversione in SARIF), `dettagli_caso.py` (esito per caso), `confronta_ripetizioni.py`, `regole_per_caso.py` e `cwe_regola.py` (regole Semgrep scattate e loro CWE) |
| `config/` | `Modelfile` di Ollama, ordine dei casi (`case_order*.csv`), soluzione dei giri da 12 casi (`key_*.csv`), elenco dei pacchetti dei due ambienti |
| `results/` | Punteggi (`*.txt`), una riga per caso (`*_casi.csv`, `dettagli_*.csv`), SARIF dei modelli (`sarif/`), output grezzi di ogni caso (`runs/`: `meta.json`, `stdout`, `stderr`, `vulnhuntr.jsonl`) e tentativi falliti per cause esterne (`archivio/`) |
| `docs/` | `diario.md` (cronologia del lavoro con numeri e decisioni), `analisi_casi.md`, `copertura.md`, `limiti.md` |

Non sono nel repository: `external/` (benchmark e regole), `work/` (copie dei casi), gli ambienti virtuali
e `results/raw/` (il SARIF grezzo di Semgrep, ricostruibile con `scripts/run_semgrep.ps1`).

## Cosa non è stato fatto

- Qwen non è stato eseguito sui 120 casi (circa 40 ore su CPU): solo 12 casi per framework.
- Gemini su FastAPI è stato eseguito una sola volta; la ripetizione non è stata fatta.
- Non sono state provate le cartelle Django e le versioni legacy del benchmark.
- Non sono stati calcolati intervalli di confidenza: i confronti vanno letti con le cautele di
  [`docs/limiti.md`](docs/limiti.md).

## Scostamenti dal metodo e incidenti

- Il caso 00031 (Gemini) è stato rieseguito dopo aver corretto l'ambiente con cui il runner lancia
  Vulnhuntr; la cartella del tentativo fallito è in `results/archivio/`.
- Nella ripetizione di Gemini su Flask, 21 esecuzioni interrotte da errori del servizio (19 con 503, un
  timeout, una interrotta a mano) sono state rifatte; i log dei tentativi sono in `results/archivio/`.
  Gli errori `Validation failed` di Vulnhuntr non sono stati rieseguiti.
- Il 2026-12-10, dalla tarda mattinata al pomeriggio, il servizio Gemini ha risposto con 503 "high demand"
  quasi sempre; la corsa su FastAPI è stata rifatta da zero dopo il ripristino.