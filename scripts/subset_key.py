"""Crea una copia del file delle risposte corrette (CSV del benchmark) che contiene
solo i casi dei primi N giri di config/case_order.csv.

Serve per confrontare piu' strumenti sugli STESSI casi quando uno di loro (Qwen)
e' stato eseguito solo su una parte del campione: lo scorer calcola le percentuali
su tutti i casi del file, quindi con il file completo i casi non eseguiti
verrebbero contati come mancati.

Uso: python subset_key.py <expectedresults.csv> <case_order.csv> <giri> <output.csv>
"""
import csv
import sys

chiave, ordine, giri, uscita = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
casi = {"BenchmarkTest" + r["caso"] for r in csv.DictReader(open(ordine, newline="", encoding="utf-8"))
        if int(r["giro"]) <= giri}
tenute = 0
with open(chiave, encoding="utf-8") as f, open(uscita, "w", encoding="utf-8", newline="") as o:
    for riga in f:
        if riga.startswith("#") or not riga.strip():
            o.write(riga)
        elif riga.split(",")[0].strip() in casi:
            o.write(riga)
            tenute += 1
print(f"Casi tenuti: {tenute} (attesi {len(casi)})")