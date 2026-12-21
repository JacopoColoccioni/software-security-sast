# Software Security – Analisi SAST su BenchProctor (Python)

Confronto tra tre configurazioni di analisi statica della sicurezza su codice Python vulnerabile
(benchmark **BenchProctor**, release 2026.12.01, framework **Flask** e **FastAPI**):

1. **Semgrep CE** con le regole della community;
2. **Vulnhuntr + Qwen** (modello locale via Ollama, su scheda grafica integrata);
3. **Vulnhuntr + Gemini** (API gratuita di Google).

Il benchmark contiene casi con la soluzione nota (metà vulnerabili, metà sicuri), quindi ogni
strumento riceve un voto: **Score = TPR − FPR**, cioè la percentuale di difetti veri trovati meno la
percentuale di casi sicuri segnalati per errore.

## Esplora i risultati

I risultati si possono guardare senza installare nulla, in un notebook interattivo che ricalcola tabelle e
grafici dai file salvati in `results/`:

[![Apri in Binder](https://mybinder.org/badge_logo.svg)](https://mybinder.org/v2/gh/JacopoColoccioni/software-security-sast/HEAD?urlpath=lab/tree/notebooks/risultati_sast.ipynb)

Apri il link, attendi qualche minuto che Binder prepari l'ambiente e dal menu *Run* scegli *Run All Cells*
(oppure esegui le celle una alla volta). Il notebook non esegue Semgrep né i modelli e non
usa chiavi API: legge i risultati già salvati. In locale: `pip install -r binder/requirements.txt`, poi
`jupyter lab notebooks/risultati_sast.ipynb`.

## Risultati in sintesi

Campione di **120 casi** (6 categorie: sqli, xss, cmdi, codeinj, pathtraver, ssrf), le categorie che
Vulnhuntr sa cercare. Tutti e tre gli strumenti sono stati eseguiti sugli stessi 120 casi di ciascun framework.

| Strumento | Framework | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|---|
| Semgrep | Flask | 34 | 30 | 26 | 30 | 56,7% | 50,0% | +6,7 |
| Semgrep | FastAPI | 36 | 32 | 24 | 28 | 60,0% | 53,3% | +6,7 |
| Vulnhuntr + Gemini (corsa 1) | Flask | 59 | 23 | 1 | 37 | 98,3% | 38,3% | +60,0 |
| Vulnhuntr + Gemini (corsa 2) | Flask | 59 | 24 | 1 | 36 | 98,3% | 40,0% | +58,3 |
| Vulnhuntr + Qwen | Flask | 52 | 26 | 8 | 34 | 86,7% | 43,3% | +43,3 |
| Vulnhuntr + Gemini | FastAPI | 60 | 25 | 0 | 35 | 100,0% | 41,7% | +58,3 |
| Vulnhuntr + Qwen | FastAPI | 52 | 30 | 8 | 30 | 86,7% | 50,0% | +36,7 |

Cosa se ne ricava:

- **Entrambi i modelli superano Semgrep su entrambi i framework.** Su Flask Gemini di circa 52-53 punti di
  Score (anche rifacendo la corsa) e Qwen di circa 37; su FastAPI Gemini di circa 52 e Qwen di 30. Con 120
  casi sono differenze molto più grandi del rumore osservato tra due corse di Gemini (1,7 punti).
- **Gemini sta sopra Qwen su entrambi i framework:** circa 15-17 punti su Flask (+60,0 e +58,3 contro
  +43,3) e circa 22 su FastAPI (+58,3 contro +36,7). L'ordine Gemini, Qwen, Semgrep non cambia togliendo
  pathtraver e ssrf. Qwen è stato eseguito una sola volta per framework e il suo rumore non è misurato:
  la direzione è coerente, l'entità è incerta. Qwen è il più debole su sqli (Score -20 su Flask e 0 su
  FastAPI: segnala come vulnerabili 9 e 7 casi sicuri su 10).
- **Semgrep segnala la funzione pericolosa, non il pericolo.** In `cmdi` e `codeinj` segnala tutti
  i casi, anche quelli resi sicuri da un controllo (FPR 100%); su `pathtraver` e `ssrf` non produce
  rilevazioni valide per lo scorer.
- **I due approcci si completano.** Sulle categorie che Vulnhuntr non cerca (per esempio `deserial`,
  `securecookie`, `weakcipher`) Semgrep ottiene punteggi positivi (+70, +40, +40 su Flask).
- **I modelli linguistici hanno difetti propri:** propongono attacchi che il codice in realtà blocca,
  dichiarano sempre confidenza 9-10 (anche quando sbagliano), non sono deterministici (per Gemini circa l'11%
  dei verdetti cambia tra due corse; per Qwen non è misurato) e a volte rispondono in un formato che Vulnhuntr non accetta.

I limiti completi sono in [`docs/limiti.md`](docs/limiti.md); leggili prima di citare i numeri.

## Cosa è stato fatto

### Benchmark e punteggio

BenchProctor ha 18 categorie di vulnerabilità × 20 casi (10 vulnerabili e 10 sicuri) per ciascuna
cartella (framework). Sono state usate `flask` e `fastapi`; le altre cartelle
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
6 categorie del benchmark: 120 casi per framework. L'ordine dei casi è fissato in anticipo in
`config/case_order*.csv`, a giri bilanciati da 12 casi (1 vulnerabile e 1 sicuro per categoria). Gemini e
Qwen sono stati eseguiti sui 120 casi di entrambi i framework. Tempo di calcolo totale di Qwen: circa 16,5
ore su Flask e circa 11,4 ore su FastAPI.

**Cambio di backend a metà esperimento.** I primi circa 40 casi di Qwen su Flask (giri 1-3 e l'inizio del
4) e i primi 12 su FastAPI sono stati eseguiti sulla CPU (circa 21 minuti a caso su Flask, circa 8 su
FastAPI). I casi successivi sono stati eseguiti sulla scheda grafica integrata (Intel Iris Xe, backend
Vulkan di Ollama), dove un caso riuscito richiede circa 3-8 minuti. Modello e parametri sono gli stessi. I
tempi non sono un confronto controllato CPU/GPU: i casi sono diversi, e i tentativi bloccati (vedi
"Scostamenti e incidenti") hanno annullato gran parte del guadagno.

### Risultati per categoria (120 casi, Score)

| Categoria | Semgrep (Flask) | Gemini (Flask, corsa 1) | Qwen (Flask) | Semgrep (FastAPI) | Gemini (FastAPI) | Qwen (FastAPI) |
|---|---|---|---|---|---|---|
| sqli | +30 | +60 | -20 | +30 | +60 | 0 |
| xss | +10 | +40 | +60 | +10 | +60 | +50 |
| cmdi | 0 | +100 | +50 | 0 | +90 | +70 |
| codeinj | 0 | +90 | +90 | 0 | +100 | +40 |
| pathtraver | 0 | +30 | +10 | 0 | +40 | +20 |
| ssrf | 0 | +40 | +70 | 0 | 0 | +40 |

Con 20 casi per categoria, un caso vale 10 punti: le differenze tra categorie e tra framework
(per esempio ssrf) vanno lette con cautela.

### Ripetibilità e sensibilità del campione

- **Ripetibilità (Gemini, Flask, 120 casi).** Verdetto identico in 107 casi su 120 (89,2%); 13 cambiano
  (concentrati in ssrf e pathtraver) e si compensano: Score da +60,0 a +58,3. Una ripetizione su FastAPI
  è stata tentata e non è stata eseguita. Qwen non è stato ripetuto: il suo rumore non è misurato.
- **Sensibilità.** Togliendo `pathtraver` e `ssrf` (dove Semgrep non rileva nulla) il vantaggio dei modelli
  su Semgrep non diminuisce. Flask: Gemini-Semgrep da 53,3 a 62,5 punti, Qwen-Semgrep da 36,7 a 35,0.
  FastAPI: Gemini-Semgrep da 51,7 a 67,5, Qwen-Semgrep invariato a 30,0. Il distacco di Gemini su Qwen
  sale (Flask da 16,7 a 27,5; FastAPI da 21,7 a 37,5), perché Gemini è più debole proprio su pathtraver e
  ssrf (molti falsi allarmi); l'ordine Gemini, Qwen, Semgrep non cambia.

### Analisi dei casi sbagliati

[`docs/analisi_casi.md`](docs/analisi_casi.md) contiene 12 schede (tutti gli 11 errori del primo giro su
Flask più un caso con affermazione falsa): cosa ha detto lo strumento, cosa fa davvero il codice, perché
sbaglia. Le schede riguardano il primo giro di Flask (12 casi); l'esito di Qwen su quei 12 casi non è
cambiato dopo il completamento dei 120. Tre schemi ricorrenti:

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
| Benchmark | BenchProctor release 2026.12.01, (cartelle `flask` e `fastapi`) |
| Semgrep CE | 1.188.0 (Python 3.11.5) |
| Regole Semgrep | repository `semgrep-rules`, cartella `python` |
| Vulnhuntr | 0.1.0, (Python 3.10.11; jedi 0.18.0, parso 0.8.0, openai 1.109.1, pydantic 2.14.4) |
| Ollama | 0.40.21 (rilevata il 5 dicembre) e 0.40.22 (log del server del 16 dicembre); non è noto quando sia cambiata |
| Modello locale | `qwen3:4b-instruct-2507-q4_K_M` (variante `qwen-vuln` con contesto 16384, `config/Modelfile`) |
| Modello Gemini | `gemini-3.1-flash-lite`, piano gratuito (limiti letti il 2026-12-05: 15 richieste/minuto, 500/giorno) |
| Git | 2.50.0 (Windows) |
| Sistema | Windows, PowerShell 5.1, 15,7 GB di RAM, nessuna GPU dedicata; Qwen su CPU e poi sulla scheda grafica integrata Intel Iris Xe (backend Vulkan di Ollama, variabili `OLLAMA_VULKAN=1` e `OLLAMA_IGPU_ENABLE=1`) |

Vulnhuntr richiede Python 3.10 (la libreria `parso` 0.8.0 non supporta 3.11), quindi gira in un ambiente
virtuale separato da quello di Semgrep. L'elenco esatto dei pacchetti dei due ambienti è in
`config/requirements-semgrep-freeze.txt` e `config/requirements-vulnhuntr-freeze.txt`.

## Come ripetere il lavoro

Tutti i comandi sono PowerShell, dalla radice del progetto.

**1. Ambienti.** Servono Python 3.11 e Python 3.10 (per Vulnhuntr) e Git, che il file dei pacchetti di
Vulnhuntr usa per scaricare il programma dal suo repository.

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

**3. Semgrep su Flask.** Lo script `scripts\run_semgrep.ps1` non ha parametri: analizza i 360 casi Flask,
scrive il SARIF grezzo in `results\raw\semgrep.sarif` (cartella ignorata da Git) e salva i punteggi in
`results\semgrep_sample120.txt` (6 categorie) e `results\semgrep_full360.txt` (tutte le 18).

```powershell
.\scripts\run_semgrep.ps1
```

**4. Variabili comuni e Semgrep su FastAPI.** Per FastAPI non c'è uno script: è lo stesso comando con la
cartella `fastapi` e un altro nome per il SARIF (lo scorer vuole un SARIF per cartella).

```powershell
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"
$py   = ".\.venv-semgrep\Scripts\python.exe"
$bp   = "external\BenchProctor\Benchmarks\standalone\python"
$sc   = "$bp\score_sarif.py"
$key  = "$bp\flask\expectedresults-2026.12.01.csv"
$keyf = "$bp\fastapi\expectedresults-2026.12.01.csv"
$cat  = "sqli,cmdi,codeinj,pathtraver,xss,ssrf"

.\.venv-semgrep\Scripts\semgrep.exe scan --config external\semgrep-rules\python --metrics off --disable-version-check --no-git-ignore --sarif --output results\raw\semgrep_fastapi.sarif $bp\fastapi\testcode
& $py $sc results\raw\semgrep_fastapi.sarif $keyf --categories $cat | Out-File -Encoding utf8 results\semgrep_fastapi_sample120.txt
& $py $sc results\raw\semgrep_fastapi.sarif $keyf | Out-File -Encoding utf8 results\semgrep_fastapi_full360.txt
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

**7. Vulnhuntr con Qwen su Flask** (120 casi: circa 16 ore con la scheda grafica integrata per gran parte
dei casi, circa 40 ore solo su CPU; timeout di 45 minuti per tentativo). Lo stesso comando, rilanciato, salta
i casi già completati. Se Ollama risponde `could not be reached` il caso va archiviato in `results/archivio/`
e rifatto; `Validation failed` si tiene come risultato.

```powershell
& $py scripts\run_vulnhuntr.py --provider qwen --rounds 10
& $py scripts\vulnhuntr_to_sarif.py --provider qwen
& $py $sc results\sarif\vulnhuntr_qwen.sarif $key --categories $cat | Out-File -Encoding ascii results\vulnhuntr_qwen_sample120.txt
& $py scripts\dettagli_caso.py $sc results\sarif\vulnhuntr_qwen.sarif $key results\dettagli_120_qwen.csv $cat
& $py scripts\dettagli_caso.py $sc results\raw\semgrep.sarif $key results\dettagli_120_semgrep.csv $cat
```

Per usare la scheda grafica integrata su Windows, Ollama ha il backend Vulkan; nelle prove si sono impostate
`OLLAMA_VULKAN=1` e `OLLAMA_IGPU_ENABLE=1` e si è controllato con `ollama ps` che il modello risultasse
`100% GPU`.

**8. FastAPI.** Stessi passi con un altro elenco di casi, un'altra cartella di lavoro e un altro nome
per i risultati (i numeri dei casi si ripetono tra i framework). Qwen su FastAPI richiede circa 11 ore:

```powershell
& $py scripts\run_vulnhuntr.py --provider gemini --rounds 10 --nome-run gemini_fastapi --order config\case_order_fastapi.csv --source $bp\fastapi\testcode --work-dir work\cases_fastapi
& $py scripts\vulnhuntr_to_sarif.py --provider gemini --runs results\runs\gemini_fastapi --out-sarif results\sarif\vulnhuntr_gemini_fastapi.sarif --out-csv results\vulnhuntr_gemini_fastapi_casi.csv
& $py $sc results\sarif\vulnhuntr_gemini_fastapi.sarif $keyf --categories $cat

& $py scripts\run_vulnhuntr.py --provider qwen --rounds 10 --nome-run qwen_fastapi --order config\case_order_fastapi.csv --source $bp\fastapi\testcode --work-dir work\cases_fastapi
& $py scripts\vulnhuntr_to_sarif.py --provider qwen --runs results\runs\qwen_fastapi --out-sarif results\sarif\vulnhuntr_qwen_fastapi.sarif --out-csv results\vulnhuntr_qwen_fastapi_casi.csv
& $py $sc results\sarif\vulnhuntr_qwen_fastapi.sarif $keyf --categories $cat | Out-File -Encoding ascii results\vulnhuntr_qwen_fastapi_sample120.txt
```

**9. Dettaglio per caso.** `dettagli_caso.py` dà, per ogni strumento, l'esito (TP, FP, FN o TN) di ogni
caso. Per Flask i file dei 120 casi si generano come al passo 7 (Qwen e Semgrep); per FastAPI:

```powershell
& $py scripts\dettagli_caso.py $sc results\raw\semgrep_fastapi.sarif $keyf results\dettagli_fastapi_120_semgrep.csv $cat
& $py scripts\dettagli_caso.py $sc results\sarif\vulnhuntr_gemini_fastapi.sarif $keyf results\dettagli_fastapi_120_gemini.csv $cat
& $py scripts\dettagli_caso.py $sc results\sarif\vulnhuntr_qwen_fastapi.sarif $keyf results\dettagli_fastapi_120_qwen.csv $cat
```

Per le schede di `docs/analisi_casi.md` (primo giro di Flask, 12 casi) `subset_key.py` ristringe la soluzione
del benchmark a quei casi:

```powershell
& $py scripts\subset_key.py $key config\case_order.csv 1 config\key_giro1.csv
& $py scripts\dettagli_caso.py $sc results\raw\semgrep.sarif config\key_giro1.csv results\dettagli_giro1_semgrep.csv $cat
& $py scripts\dettagli_caso.py $sc results\sarif\vulnhuntr_gemini.sarif config\key_giro1.csv results\dettagli_giro1_gemini.csv $cat
& $py scripts\dettagli_caso.py $sc results\sarif\vulnhuntr_qwen.sarif config\key_giro1.csv results\dettagli_giro1_qwen.csv $cat
```

I file `dettagli_fastapi_giro1_*.csv` e `config/key_fastapi_giro1.csv` (primo giro da 12 casi su FastAPI)
restano nel repository ma non sono più usati nei confronti. `scripts\confronta_ripetizioni.py` confronta le
due corse di Gemini su Flask.

## Struttura del repository

| Percorso | Contenuto |
|---|---|
| `scripts/` | Programmi: `run_semgrep.ps1`, `select_cases.py` (ordine dei casi), `subset_key.py` (soluzione ristretta a un sottoinsieme), `run_vulnhuntr.py` (esecuzione di Vulnhuntr), `vulnhuntr_to_sarif.py` (conversione in SARIF), `dettagli_caso.py` (esito per caso), `confronta_ripetizioni.py`, `regole_per_caso.py` e `cwe_regola.py` (regole Semgrep scattate e loro CWE) |
| `config/` | `Modelfile` di Ollama, ordine dei casi (`case_order*.csv`), soluzione dei giri da 12 casi (`key_*.csv`), elenco dei pacchetti dei due ambienti |
| `results/` | Punteggi (`*.txt`), una riga per caso (`*_casi.csv`, `dettagli_*.csv`), SARIF dei modelli (`sarif/`), output grezzi di ogni caso (`runs/`: `meta.json`, `stdout`, `stderr`, `vulnhuntr.jsonl`) e tentativi falliti per cause esterne (`archivio/`) |
| `docs/` | `analisi_casi.md`, `copertura.md`, `limiti.md` |
| `notebooks/` | `risultati_sast.ipynb`: notebook che legge i risultati salvati e produce tabelle e grafici (si può eseguire con *Run All*) |
| `binder/` | `requirements.txt` per aprire il notebook su Binder |

Non sono nel repository: `external/` (benchmark e regole), `work/` (copie dei casi), gli ambienti virtuali
e `results/raw/` (i SARIF grezzi di Semgrep, ricostruibili con i passi 3 e 4 di "Come ripetere il lavoro").

## Cosa non è stato fatto

- Qwen non è stato ripetuto su nessun framework: il suo rumore tra corse non è misurato.
- Gemini su FastAPI è stato eseguito una sola volta; la ripetizione non è stata fatta.
- Non sono state provate le cartelle Django e le versioni legacy del benchmark.

## Scostamenti dal metodo e incidenti

- Il caso 00031 (Gemini) è stato rieseguito dopo aver corretto l'ambiente con cui il runner lancia
  Vulnhuntr; la cartella del tentativo fallito è in `results/archivio/`.
- Nella ripetizione di Gemini su Flask, 21 esecuzioni interrotte da errori del servizio (19 con 503, un
  timeout, una interrotta a mano) sono state rifatte; i log dei tentativi sono in `results/archivio/`.
  Gli errori `Validation failed` di Vulnhuntr non sono stati rieseguiti.
- Qwen, richieste bloccate: dopo il passaggio alla scheda grafica alcuni casi sono rimasti fermi per
  decine di minuti e sono finiti con `The server could not be reached` (su Flask 00107, 00090 e 00016; su
  FastAPI 00118 e 00026, con 4190 e 3620 s). Nel log di Ollama le richieste risultano `POST ... 500` dopo
  esattamente 10 minuti: la lettura più probabile, non verificata, è che il modello non smetta di
  generare e il client di Vulnhuntr rinunci dopo 10 minuti e ritenti (circa 30 minuti per tentativo).
  Non è, come si era ipotizzato all'inizio, la sospensione del portatile. Come per gli errori di ambiente
  di Gemini, questi casi sono stati archiviati in `results/archivio/` e rieseguiti una volta (00090 era
  stato interrotto a mano e rifatto da capo); se la causa è il modello e non l'ambiente, il rilancio dà a
  Qwen una seconda possibilità che gli altri casi non hanno. Effetto sui punteggi: su Flask il rilancio di 00016
  ha portato lo Score da +45,0 a +43,3 (i rilanci di 00107 e 00090 sono avvenuti prima del completamento
  dei 120 casi e non è stato calcolato lo Score senza di essi); su FastAPI i due rilanci hanno aggiunto un
  vero positivo (ssrf) e un falso positivo (xss), con Score invariato a +36,7 (il risultato precedente al
  rilancio è in `results/vulnhuntr_qwen_fastapi_sample120_prima_rilancio.txt`). Gli errori `Validation
  failed` rimasti (8 su Flask, 10 su FastAPI) sono risposte del modello e non sono stati rieseguiti.
- Il 2026-12-10, dalla tarda mattinata al pomeriggio, il servizio Gemini ha risposto con 503 "high demand"
  quasi sempre; la corsa su FastAPI è stata rifatta da zero dopo il ripristino.