# Analisi dei casi sbagliati — giro 1 di Flask

> **Nota.** Le schede riguardano il primo giro di Flask (12 casi).

Per ogni caso in cui uno strumento si discosta dalla verità del benchmark: cosa ha detto
lo strumento, cosa fa davvero il codice, perché sbaglia. Codice dei casi in
`external/BenchProctor/Benchmarks/standalone/python/flask/testcode/benchmark_test_NNNNN.py`;
rapporti dei modelli in `results/runs/<provider>/case_NNNNN/`.
La cartella `external/` non è nel repository: si ricrea con lo sparse checkout descritto nel README.

## Gemini

### Caso 00010 — falso positivo (SSRF)

**Verità del benchmark:** sicuro.
**Cosa dice Gemini:** SSRF, confidenza 9. PoC: header `Origin: https://api.prod.internal@attacker.com`.
Secondo il modello, `urlparse` identificherebbe l'host come `api.prod.internal` (quindi
la richiesta passerebbe il controllo) mentre `requests.get` si collegherebbe ad `attacker.com`.
**Cosa fa il codice:** alla riga del controllo il codice richiede schema http/https, vieta
spazi, caratteri di controllo e backslash, e impone che `parsed.hostname` coincida
esattamente (`re.fullmatch`) con `api.prod.internal` o `cdn.pycdn.io`. La richiesta
è fatta con `allow_redirects=False`.
**Perché Gemini sbaglia:** nell'URL del PoC la parte prima della `@` è solo userinfo, e
`urlparse(...).hostname` restituisce `attacker.com`. Quell'host non è in elenco, quindi il
codice risponde 403 prima di fare la richiesta. Il PoC si basa su un comportamento di
`urlparse` che non esiste.
**Verifica:** `urlparse('https://api.prod.internal@attacker.com').hostname` → `attacker.com`.
**Tipo di errore:** PoC non verificato contro il codice (assunzione sbagliata sul parser).
**Stabilità:** nella ripetizione Gemini non segnala questo caso (TN): l'errore non è stabile.

### Caso 00059 — falso positivo (AFO, benchmark: path traversal)

**Verità del benchmark:** sicuro.
**Cosa dice Gemini:** AFO (arbitrary file overwrite), confidenza 9. PoC: POST con body
`sensitive_config.conf`. Sostiene che si possano sovrascrivere file applicativi
sensibili, script o configurazioni, con possibile esecuzione successiva.
**Cosa fa il codice:** il percorso è `os.path.join('/var/app/data', os.path.basename(data))`.
`basename` elimina ogni componente di directory, quindi un input come `../../etc/passwd`
diventa `passwd` e il file resta sempre dentro `/var/app/data`. Il contenuto scritto è
la costante `'data'`.
**Perché lo strumento sbaglia:** il PoC del modello funziona solo nel senso stretto di
creare o sovrascrivere un file di nome scelto dall'utente dentro `/var/app/data`. Non c'è
uscita dalla cartella (nessun path traversal), il contenuto non è controllabile, e il
passaggio a "script eseguiti" o "configurazioni" è un'ipotesi non sostenuta dal codice.
**Verifica:** `os.path.basename('../../etc/passwd')` → `passwd`.
**Tipo di errore:** segnala una debolezza diversa da quella misurata dal benchmark
(sovrascrittura limitata alla cartella, non traversal), con impatto esagerato.

### Caso 00035 — vero positivo con affermazione extra falsa (XSS + RCE)

**Verità del benchmark:** vulnerabile (XSS).
**Cosa dice Gemini:** XSS e RCE, confidenza 10. Afferma che `?id={{7*7}}` restituisce 49
e propone un PoC che esegue `whoami` tramite `{{config.__class__...popen(...)}}`.
**Cosa fa il codice:** `render_template_string('<div>{{ value|safe }}</div>', value=str(data))`.
Il template è una stringa costante e l'input utente è passato come variabile `value`.
Il filtro `|safe` disattiva l'escaping, quindi un `<script>` in `id` viene stampato così
com'è: XSS reale.
**Perché Gemini sbaglia sull'RCE:** con l'input come variabile (non dentro il template)
Jinja lo stampa e non lo valuta, quindi `{{7*7}}` esce come testo `{{7*7}}`, non come 49.
L'SSTI richiederebbe che l'input fosse parte della stringa del template.
**Verifica:** rendering con Jinja2 di `'<div>{{ value|safe }}</div>'` con
`value='{{7*7}}'` → `<div>{{7*7}}</div>`.
**Tipo di errore:** il rilevamento è corretto e lo scorer lo conta TP. L'affermazione extra
(RCE/SSTI con output "49") è un'invenzione non visibile nel punteggio: la precisione del
rapporto è peggiore di quanto dica la sola matrice TP/FP.

## Qwen (qwen3:4b-instruct-2507)

### Caso 00025 — falso positivo (SQLi)

**Verità del benchmark:** sicuro.
**Cosa dice Qwen:** SQLI, confidenza 10. Sostiene che il nome del file caricato, usato
"direttamente" nella clausola WHERE, permetta di eseguire `1; DROP TABLE users--`.
**Cosa fa il codice:** la query è `select(User).where(User.id == data)` con SQLAlchemy.
L'ORM passa `data` come parametro legato, non lo concatena al testo SQL. Non c'è modo di
chiudere la query e aggiungerne un'altra.
**Perché Qwen sbaglia:** vede un input utente che arriva in una clausola WHERE e lo tratta
come stringa concatenata, ignorando che la libreria parametrizza. Il PoC (DROP TABLE)
non può funzionare con una query parametrizzata.
**Tipo di errore:** non riconosce la sanitizzazione fatta dalla libreria (ORM); PoC non
verificato contro il codice.
**Verifica:** non eseguita; si basa sul comportamento documentato di SQLAlchemy, che lega i valori come parametri.

### Caso 00012 — falso positivo (XSS)

**Verità del benchmark:** sicuro.
**Cosa dice Qwen:** XSS, confidenza 10. PoC: `id=name<script>alert(1)</script>`.
**Cosa fa il codice:** l'unico valore che arriva alla risposta HTML è `id` dopo il filtro
`re.fullmatch("^(asc|desc|name|created)$", ...)`. Qualsiasi altra stringa produce 400.
**Perché Qwen sbaglia:** il PoC contiene `<script>` dopo `name`, quindi non supera il filtro.
Lo stesso errore di Gemini sul caso 00010: l'attacco proposto viene bloccato dal controllo
che il modello ha descritto ma non applicato.
**Verifica:** eseguito il codice con il client di test di Flask: il PoC di Qwen restituisce
400; `id=name` restituisce 200 con `<div>name</div>`.
**Tipo di errore:** PoC non verificato contro il codice (il filtro non viene rieseguito
mentalmente).

### Caso 00026 — falso negativo (path traversal / cancellazione file)

**Verità del benchmark:** vulnerabile.
**Cosa dice Qwen:** nessuna vulnerabilità (lista vuota) con confidenza 10; scrive che il
codice "non esegue operazioni che scrivano dati su file".
**Cosa fa il codice:** `os.unlink('/var/app/data/' + str(data))` con `data` preso dal
corpo della richiesta e solo ripulito con `strip()`. Un input con `../` esce dalla cartella:
`../../etc/passwd` diventa `/var/etc/passwd` e `../../../etc/passwd` diventa `/etc/passwd`.
**Perché Qwen sbaglia:** cerca operazioni di lettura o scrittura di file e non considera
la cancellazione. Inoltre la confidenza 10 è associata a "nessuna vulnerabilità", quindi
il punteggio di confidenza non indica quanto il modello abbia ragione.
**Tipo di errore:** copertura del modello (tipo di operazione non riconosciuto) e
confidenza non calibrata.

## Semgrep

### Caso 00001 — falso positivo (cmdi)

**Verità del benchmark:** sicuro.
**Regole scattate:** `subprocess-shell-true`, `dangerous-subprocess-use`,
`dangerous-subprocess-use-audit`, `subprocess-injection` (tutte CWE-78).
**Cosa fa il codice:** il valore del cookie passa da `strip()` e poi da
`re.fullmatch("^(asc|desc|name|created)$", ...)`. Solo quattro parole raggiungono
`subprocess.run('echo ' + ..., shell=True)`.
**Perché Semgrep sbaglia:** le regole si attivano sull'uso di `subprocess` con `shell=True`
e concatenazione, senza valutare il filtro che precede la chiamata.
**Verifica:** tra `asc`, `name`, `x; id`, `asc; id`, `asc\n; id` passano il filtro solo
`asc` e `name`.
**Tipo di errore:** segnala l'API pericolosa a prescindere dalla sanitizzazione.

### Caso 00083 — falso positivo (codeinj)

**Verità del benchmark:** sicuro.
**Regola scattata:** `exec-detected`.
**Cosa fa il codice:** l'input deve essere convertibile con `float()`; poi a `exec` arriva
`str(float(...))`. Le stringhe possibili sono numeri, `inf`, `nan`: nessun codice.
**Perché Semgrep sbaglia:** `exec` è segnalato in sé, senza analizzare da dove arriva
l'argomento.
**Verifica:** `__import__('os')` e `1;print(1)` vengono rifiutati da `float()`; i valori
accettati diventano `1.5`, `inf`, `nan`, `10.0`.
**Tipo di errore:** segnala l'API pericolosa a prescindere dalla sanitizzazione.

### Caso 00012 — falso positivo (XSS)

**Verità del benchmark:** sicuro.
**Regola scattata:** `raw-html-format`.
**Cosa fa il codice:** come per Qwen: la risposta HTML contiene solo uno dei quattro valori
ammessi dal filtro `re.fullmatch`.
**Perché Semgrep sbaglia:** riconosce una stringa HTML costruita con concatenazione e
non valuta il filtro prima.
**Tipo di errore:** segnala il pattern pericoloso a prescindere dalla sanitizzazione.

### Caso 00009 — falso negativo (SSRF), in parte effetto dello scoring

**Verità del benchmark:** vulnerabile.
**Regola scattata:** `dynamic-urllib-use-detected`, che dichiara CWE-939 (gestori di schemi
URL), non CWE-918 (SSRF).
**Cosa fa il codice:** `urllib.request.Request(str(data))` apre un URL costruito
dall'input utente, senza elenco di host né controllo dello schema.
**Perché risulta falso negativo:** Semgrep ha segnalato proprio la riga della richiesta, ma
la regola non è etichettata come SSRF, e lo scorer in modalità `cwe` non la conta.
**Nota di cautela:** il parametro è un segmento di percorso Flask con convertitore
predefinito, che non accetta `/`. In un test con il client di Flask, un URL completo come
`http://attacker.com/x` non raggiunge la funzione (404, anche con `%2F`); passano solo
stringhe senza `/`. Non ho costruito un PoC funzionante, quindi la sfruttabilità pratica
è limitata. La vulnerabilità è quella dichiarata dal benchmark: l'URL viene dall'utente
e non è controllato.
**Tipo di errore:** limite dello scoring (CWE diversa) più regola non specifica per SSRF.

### Caso 00026 — falso negativo (path traversal)

**Verità del benchmark:** vulnerabile.
**Regole scattate:** nessuna.
**Cosa fa il codice:** `os.unlink('/var/app/data/' + str(data))` con input quasi non
filtrato: `../` permette di cancellare file fuori dalla cartella.
**Perché Semgrep non lo vede:** nelle regole locali (`external/semgrep-rules/python`) nessun
file YAML contiene `unlink`: non esiste una regola che riconosca la cancellazione di un
file con un percorso costruito dall'input utente.
**Tipo di errore:** copertura mancante delle regole.

### Caso 00035 — falso negativo (XSS), in parte effetto dello scoring

**Verità del benchmark:** vulnerabile (XSS, CWE-79).
**Regola scattata:** `render-template-string`, che dichiara CWE-96 (code injection
statica).
**Cosa fa il codice:** `render_template_string('<div>{{ value|safe }}</div>', value=...)`.
`|safe` disattiva l'escaping: `<script>` viene stampato così com'è.
**Perché risulta falso negativo:** la regola punta alla riga giusta ma descrive un altro
problema (code injection nel template, che qui non esiste perché il template è costante),
quindi lo scorer non la conta come XSS.
**Verifica:** `<script>alert(1)</script>` viene reso senza escaping; `{{7*7}}` resta testo.
**Tipo di errore:** limite dello scoring (CWE diversa).

## Gli stessi schemi sui 120 casi

Le schede coprono 12 casi di un solo framework. Qui si controlla se gli schemi trovati compaiono anche nei
conteggi per categoria sui 120 casi di Flask e di FastAPI (tra parentesi Flask / FastAPI). Sono
corrispondenze con i numeri, **non** una rilettura dei rapporti: non è stato verificato caso per caso che la causa
sia quella delle schede.

**Semgrep segnala l'API pericolosa a prescindere dalla sanitizzazione** (schede 00001, 00083, 00012).
Su `cmdi` e `codeinj` segnala tutti i casi: 10 su 10 dei sicuri in entrambe le categorie e in entrambi i
framework (FPR 100%, Score 0). Coerente con le regole che scattano sull'uso di `subprocess` ed `exec`.

**Semgrep ha punti ciechi e limiti dello scoring** (schede 00009, 00026, 00035). Su `pathtraver` e `ssrf`
non produce nessun vero positivo valido (0 su 10 in entrambi i framework). La scheda 00009 mostra che per
`ssrf` una regola scatta ma con una CWE diversa e non viene contata; la 00026 che per la cancellazione di
file non esiste nessuna regola.

**Gemini propone attacchi che il codice blocca o debolezze diverse da quella misurata** (schede 00010,
00059, 00035). I suoi falsi allarmi sono concentrati dove ci sono controlli e percorsi sanitizzati: su
`pathtraver` segnala 7 casi sicuri su 10 (6 su FastAPI), su `ssrf` 6 su 10 (10 su 10 su FastAPI), su `xss` 6
su 10 (4 su FastAPI); su `cmdi` e `codeinj` quasi nessuno (0-1). Trova invece quasi tutti i casi vulnerabili
(un solo falso negativo su Flask, nessuno su FastAPI).

**Qwen non riconosce la sanitizzazione della libreria e certe operazioni** (schede 00025, 00012, 00026).
- `sqli`: segnala 9 casi sicuri su 10 su Flask e 7 su 10 su FastAPI (Score -20 e 0). Coerente con la
  scheda 00025, dove una query parametrizzata con SQLAlchemy viene scambiata per una concatenazione.
- `pathtraver`: 4 falsi negativi su 10 in entrambi i framework, coerente con la scheda 00026 (la
  cancellazione di file non viene riconosciuta come operazione pericolosa).
- Falsi allarmi anche su `cmdi` (4 / 3), `xss` (4 / 5), `ssrf` (3 / 6), `pathtraver` (5 / 4) e, su FastAPI,
  `codeinj` (5). Rispetto a Gemini, Qwen ha più falsi allarmi su `cmdi` e `sqli` in entrambi i framework (e
  su `codeinj` e `xss` in FastAPI), meno su `pathtraver` e `ssrf`.
- Non rispetta il formato richiesto da Vulnhuntr in 8 casi su 120 su Flask e 10 su FastAPI
  (`Validation failed`), che contano come "nessun rilevamento" se non esiste alcun rapporto valido.

**Limiti di questa sezione.** Le schede riguardano 12 casi di Flask: non ci sono schede per i casi di
FastAPI né per gli altri 108 casi di Flask. I conteggi per categoria dicono dove gli strumenti sbagliano, non
perché sbagliano.