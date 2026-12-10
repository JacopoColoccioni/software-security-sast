# Copertura: quale strumento vede quale categoria

Fonti: `results/semgrep_full360.txt` (Semgrep CE su tutte le 18 categorie, 360 casi) e
documentazione di Vulnhuntr (7 classi dichiarate: SQLI, XSS, SSRF, LFI, AFO, RCE, IDOR).
Le colonne di Semgrep sono *osservate*: Semgrep non ha un elenco fisso di categorie,
quindi la copertura si misura da quello che lo scorer ha contato.

| Categoria | CWE | Semgrep TP/FP/FN/TN | TPR | FPR | Score | Lettura Semgrep | Vulnhuntr dichiara? | Nel campione dei 120? |
|---|---|---|---|---|---|---|---|---|
| sqli | 89 | 7/4/3/6 | 70,0% | 40,0% | +30,0 | copre | sì (SQLI) | sì |
| xss | 79 | 7/6/3/4 | 70,0% | 60,0% | +10,0 | copre, poco selettivo | sì (XSS) | sì |
| cmdi | 78 | 10/10/0/0 | 100,0% | 100,0% | 0,0 | vede tutto, non distingue | sì (RCE) | sì |
| codeinj | 94 | 10/10/0/0 | 100,0% | 100,0% | 0,0 | vede tutto, non distingue | sì (RCE) | sì |
| pathtraver | 22 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | sì (LFI/AFO) | sì |
| ssrf | 918 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca (vedi nota) | sì (SSRF) | sì |
| deserial | 502 | 7/0/3/10 | 70,0% | 0,0% | +70,0 | copre bene | no | no |
| securecookie | 614 | 4/0/6/10 | 40,0% | 0,0% | +40,0 | copre in parte | no | no |
| weakcipher | 327 | 4/0/6/10 | 40,0% | 0,0% | +40,0 | copre in parte | no | no |
| xxe | 611 | 3/4/7/6 | 30,0% | 40,0% | −10,0 | debole | no | no |
| ldapi | 90 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| xpathi | 643 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| redirect | 601 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| trustbound | 501 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| weakhash | 328 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| weakrand | 330 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| intoverflow | 190 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |
| null_deref | 476 | 0/0/10/10 | 0,0% | 0,0% | 0,0 | cieca | no | no |

Totale Semgrep sui 360 casi: TP 52, FP 34, FN 128, TN 146 → TPR 28,9%, FPR 18,9%, Score +10,0.
Totale Semgrep sulle 6 categorie del campione: TP 34, FP 30, FN 26, TN 30 → TPR 56,7%,
FPR 50,0%, Score +6,7.

## Come leggere la tabella

- **"Cieca" non significa che nessuna regola sia scattata.** Significa che lo scorer non ha
  contato nessuna rilevazione con la CWE attesa. Per ssrf, ad esempio, la regola
  `dynamic-urllib-use-detected` scatta ma dichiara CWE-939 (caso 00009), quindi non vale.
- **Cmdi e codeinj hanno Score 0 perché Semgrep segnala tutti e 20 i casi.** Trova ogni caso
  vulnerabile (TPR 100%) ma anche ogni caso sicuro (FPR 100%): le regole riconoscono
  l'API pericolosa (`subprocess`, `exec`) e non guardano la sanitizzazione.
- **Nel campione dei 120 il confronto è giusto solo sulle 6 categorie** che Vulnhuntr
  può cercare. Le altre 12 non sono state fatte girare con Vulnhuntr: sono fuori dal suo
  ambito dichiarato. Il campione quindi favorisce Vulnhuntr; Semgrep è riportato anche
  sull'insieme completo per questo.
- In 3 delle 12 categorie escluse (deserial, securecookie, weakcipher) Semgrep ottiene un
  punteggio positivo che Vulnhuntr non può raggiungere.

- **Su FastAPI** i conteggi di Semgrep sono identici, tranne `securecookie` (0 TP invece di 4)
  e `xss` (9/8/1/2 invece di 7/6/3/4, stesso Score +10,0).