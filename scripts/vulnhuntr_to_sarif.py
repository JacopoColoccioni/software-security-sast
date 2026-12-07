"""Converte i log di Vulnhuntr (results/runs/<provider>/case_NNNNN) in un file SARIF
leggibile dallo scorer di BenchProctor, e scrive una tabella con un rigo per caso.

Regola del verdetto per ogni file (fissata prima dei risultati):
  - si guarda l'ultimo rapporto VALIDO di ogni tipo di vulnerabilita' che l'analisi
    iniziale ha indicato: l'ultimo rapporto di approfondimento di quel tipo, se c'e';
    altrimenti il rapporto dell'analisi iniziale (ad esempio se Vulnhuntr si e'
    bloccato prima dell'approfondimento);
  - e' un rilevamento solo se quel rapporto ha la lista delle vulnerabilita' NON
    vuota e confidenza >= soglia (default 7);
  - un caso senza alcun rapporto valido (errore) non produce rilevamenti e viene
    contato a parte.

Uso (dalla radice del progetto):
  python scripts/vulnhuntr_to_sarif.py --provider gemini
  python scripts/vulnhuntr_to_sarif.py --provider qwen --soglia 7
"""
import argparse
import csv
import json
from pathlib import Path

# Classe di Vulnhuntr -> CWE. RCE copre sia command injection (78) sia code
# injection (94): si dichiarano entrambi. LFI e AFO (lettura/scrittura di file)
# -> 22 (path traversal). IDOR -> 639 (nessuna categoria del benchmark).
CWE_PER_TIPO = {
    "SQLI": [89], "XSS": [79], "SSRF": [918],
    "LFI": [22], "AFO": [22], "RCE": [78, 94], "IDOR": [639],
}
DESCRIZIONE = {
    "SQLI": "SQL injection", "XSS": "Cross-site scripting", "SSRF": "Server-side request forgery",
    "LFI": "Local file inclusion", "AFO": "Arbitrary file overwrite",
    "RCE": "Remote code execution", "IDOR": "Insecure direct object reference",
}


def leggi_log(percorso):
    """Rapporti validi dal log JSON-lines di Vulnhuntr."""
    iniziale, ultimo_per_tipo, tipo_corrente, chiamate = None, {}, None, 0
    if not percorso.exists():
        return None, {}, 0
    for riga in percorso.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            e = json.loads(riga)
        except ValueError:
            continue
        ev = e.get("event")
        if ev == "Initial analysis complete" and isinstance(e.get("report"), dict) and iniziale is None:
            iniziale = e["report"]
            chiamate += 1
        elif ev == "Performing vuln-specific analysis":
            tipo_corrente = e.get("vuln_type")
        elif ev == "Secondary analysis complete" and isinstance(e.get("secondary_analysis_report"), dict):
            ultimo_per_tipo[tipo_corrente] = e["secondary_analysis_report"]
            chiamate += 1
    return iniziale, ultimo_per_tipo, chiamate


def verdetto(iniziale, ultimo_per_tipo, soglia):
    """(tipi trovati, confidenza massima, spiegazione)."""
    if iniziale is None:
        return [], None, "nessun rapporto valido"
    trovati, conf_max = [], None
    for t in iniziale.get("vulnerability_types") or []:
        rep = ultimo_per_tipo.get(t, iniziale)
        conf = rep.get("confidence_score", 0)
        tipi = rep.get("vulnerability_types") or []
        if tipi and conf >= soglia:
            for x in tipi:
                if x not in trovati:
                    trovati.append(x)
            conf_max = conf if conf_max is None else max(conf_max, conf)
    if trovati:
        return trovati, conf_max, "rilevamento"
    return [], None, "nessuna vulnerabilita' (o confidenza sotto soglia)"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", required=True, help="qwen o gemini")
    ap.add_argument("--soglia", type=int, default=7, help="confidenza minima (default 7)")
    ap.add_argument("--runs", default=None)
    ap.add_argument("--out-sarif", default=None)
    ap.add_argument("--out-csv", default=None)
    a = ap.parse_args()

    cartella_runs = Path(a.runs or f"results/runs/{a.provider}")
    out_sarif = Path(a.out_sarif or f"results/sarif/vulnhuntr_{a.provider}.sarif")
    out_csv = Path(a.out_csv or f"results/vulnhuntr_{a.provider}_casi.csv")
    out_sarif.parent.mkdir(parents=True, exist_ok=True)

    risultati, righe_csv, modello = [], [], ""
    for meta_path in sorted(cartella_runs.glob("case_*/meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        modello = meta.get("modello", modello)
        iniziale, per_tipo, chiamate = leggi_log(meta_path.parent / "vulnhuntr.jsonl")
        tipi, conf, spiegazione = verdetto(iniziale, per_tipo, a.soglia)
        for t in tipi:
            if t not in CWE_PER_TIPO:
                continue
            rep = per_tipo.get(t) or iniziale or {}
            testo = (rep.get("analysis") or "").strip()[:1000]
            risultati.append({
                "ruleId": f"vulnhuntr/{t}",
                "level": "warning",
                "message": {"text": testo or DESCRIZIONE.get(t, t)},
                "locations": [{"physicalLocation": {"artifactLocation": {
                    "uri": f"testcode/benchmark_test_{meta['caso']}.py"}}}],
                "properties": {"cwe": [f"CWE-{c}" for c in CWE_PER_TIPO[t]], "confidence": conf},
            })
        righe_csv.append({
            "caso": meta["caso"], "categoria": meta["categoria"], "vulnerabile": meta["vulnerabile"],
            "stato_esecuzione": meta["stato"], "tentativi": meta["tentativi"],
            "chiamate_valide": chiamate, "secondi": meta["secondi"],
            "tipi_trovati": "+".join(tipi), "confidenza": "" if conf is None else conf,
            "esito": spiegazione,
        })

    regole = [{
        "id": f"vulnhuntr/{t}", "name": t,
        "shortDescription": {"text": DESCRIZIONE[t]},
        "properties": {"cwe": [f"CWE-{c}" for c in cwe]},
    } for t, cwe in CWE_PER_TIPO.items()]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Vulnhuntr", "version": "0.1.0 (ead88c5)",
                "informationUri": "https://github.com/protectai/vulnhuntr", "rules": regole}},
            "properties": {"model": modello, "provider": a.provider, "soglia_confidenza": a.soglia},
            "results": risultati,
        }],
    }
    out_sarif.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(righe_csv[0].keys()))
        w.writeheader()
        w.writerows(righe_csv)

    n = len(righe_csv)
    errori = sum(1 for r in righe_csv if r["stato_esecuzione"] != "ok")
    senza_rapporto = sum(1 for r in righe_csv if r["esito"] == "nessun rapporto valido")
    print(f"Casi letti: {n} | esecuzioni terminate con errore: {errori} | senza alcun rapporto valido: {senza_rapporto}")
    print(f"Casi con almeno un rilevamento: {len({r['locations'][0]['physicalLocation']['artifactLocation']['uri'] for r in risultati})}")
    print(f"Chiamate valide totali: {sum(r['chiamate_valide'] for r in righe_csv)} | tempo totale: {sum(r['secondi'] for r in righe_csv)/60:.1f} min")
    print(f"SARIF: {out_sarif}\nTabella: {out_csv}")


main()