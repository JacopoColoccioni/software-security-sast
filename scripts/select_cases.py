"""Ordina i 120 casi del campione in 'giri' bilanciati.

Giro k = il k-esimo caso vulnerabile e il k-esimo caso sicuro di ogni categoria
(ordinati per numero del caso). Ogni giro completato contiene quindi lo stesso
numero di casi vulnerabili e sicuri per ogni categoria, e si puo' interrompere
l'esecuzione alla fine di qualsiasi giro senza squilibrare il campione.

Uso: python select_cases.py <expectedresults.csv> <output.csv>
"""
import csv
import sys

CATEGORIE = ["sqli", "cmdi", "codeinj", "pathtraver", "xss", "ssrf"]


def leggi(percorso):
    casi = {c: {"true": [], "false": []} for c in CATEGORIE}
    with open(percorso, encoding="utf-8") as f:
        for riga in f:
            riga = riga.strip()
            if not riga or riga.startswith("#"):
                continue
            nome, cat, reale = [x.strip() for x in riga.split(",")][:3]
            if cat in casi:
                casi[cat][reale.lower()].append(nome[len("BenchmarkTest"):])
    for cat in casi:
        for v in casi[cat].values():
            v.sort()
    return casi


def main():
    casi = leggi(sys.argv[1])
    for cat in CATEGORIE:
        assert len(casi[cat]["true"]) == len(casi[cat]["false"]) == 10, cat
    with open(sys.argv[2], "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["giro", "categoria", "caso", "vulnerabile", "file"])
        for k in range(10):
            for cat in CATEGORIE:
                for reale in ("true", "false"):
                    n = casi[cat][reale][k]
                    w.writerow([k + 1, cat, n, reale, f"case_{n}.py"])


main()