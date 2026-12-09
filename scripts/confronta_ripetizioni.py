"""Confronta due esecuzioni dello stesso strumento sugli stessi casi.

Legge due file prodotti da dettagli_caso.py e dice: quanti casi hanno lo stesso
verdetto (rilevato si/no), quanti sono cambiati e quali, e il punteggio di ciascuna.

Uso: python confronta_ripetizioni.py <dettagli_prima.csv> <dettagli_seconda.csv>
"""
import csv
import sys


def leggi(percorso):
    with open(percorso, newline="", encoding="utf-8") as f:
        return {r["caso"]: r for r in csv.DictReader(f)}


def punteggio(righe):
    c = {e: sum(1 for r in righe if r["esito"] == e) for e in ("TP", "FP", "FN", "TN")}
    vuln, sicuri = c["TP"] + c["FN"], c["FP"] + c["TN"]
    tpr = c["TP"] / vuln if vuln else 0.0
    fpr = c["FP"] / sicuri if sicuri else 0.0
    return c, tpr, fpr, tpr - fpr


a, b = leggi(sys.argv[1]), leggi(sys.argv[2])
comuni = sorted(set(a) & set(b))
if not comuni:
    sys.exit("Nessun caso in comune tra i due file.")
uguali = [c for c in comuni if a[c]["rilevato"] == b[c]["rilevato"]]
cambiati = [c for c in comuni if c not in uguali]

for nome, dati in (("Prima ", a), ("Seconda", b)):
    c, tpr, fpr, score = punteggio([dati[k] for k in comuni])
    print(f"{nome}: {c} TPR {tpr:.1%} FPR {fpr:.1%} Score {score:+.1%}")
print(f"\nCasi confrontati: {len(comuni)}")
print(f"Stesso verdetto:  {len(uguali)} ({len(uguali)/len(comuni):.1%})")
print(f"Verdetto cambiato: {len(cambiati)}")
for c in cambiati:
    print(f"  {c} ({a[c]['categoria']}, vulnerabile={a[c]['vulnerabile']}): "
          f"prima {a[c]['esito']} -> seconda {b[c]['esito']}")