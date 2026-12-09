"""Per ogni caso del file delle risposte dice se uno strumento lo ha rilevato,
con la STESSA logica dello scorer di BenchProctor (importato come modulo), e
classifica l'esito: TP, FP, FN, TN. Utile per l'analisi caso per caso.

Uso:
  python dettagli_caso.py <score_sarif.py> <file.sarif> <risposte.csv> <uscita.csv> [categorie]
Esempio categorie: sqli,cmdi,codeinj,pathtraver,xss,ssrf
"""
import csv
import importlib.util
import json
import sys

percorso_scorer, percorso_sarif, percorso_chiave, uscita = sys.argv[1:5]
categorie = set(sys.argv[5].split(",")) if len(sys.argv) > 5 else None

spec = importlib.util.spec_from_file_location("score_sarif", percorso_scorer)
scorer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scorer)

attesi = scorer.load_expected_results(percorso_chiave)
sarif = json.load(open(percorso_sarif, encoding="utf-8"))
rilevati, _naming, _cartelle, _stat = scorer.read_detections(attesi, sarif, match_mode="cwe")

righe = []
for nome, info in sorted(attesi.items()):
    if categorie and info["category"] not in categorie:
        continue
    vuln, trovato = info["vulnerable"], nome in rilevati
    esito = ("TP" if trovato else "FN") if vuln else ("FP" if trovato else "TN")
    righe.append({"caso": nome[len("BenchmarkTest"):], "categoria": info["category"],
                  "vulnerabile": str(vuln).lower(), "rilevato": "si" if trovato else "no", "esito": esito})

with open(uscita, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(righe[0]))
    w.writeheader()
    w.writerows(righe)
conteggi = {e: sum(1 for r in righe if r["esito"] == e) for e in ("TP", "FP", "FN", "TN")}
print(f"{len(righe)} casi: {conteggi}")