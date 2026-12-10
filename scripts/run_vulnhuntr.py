"""Esegue Vulnhuntr su un elenco di casi del benchmark, uno alla volta.

Per ogni caso:
  - crea (una volta) una cartella isolata work/cases/case_NNNNN con il solo
    file del caso rinominato (nome neutro) piu' app_runtime.py;
  - lancia Vulnhuntr con il modello scelto, in una cartella di esecuzione
    dedicata results/runs/<provider>/case_NNNNN;
  - salva stdout, stderr, il log di Vulnhuntr (vulnhuntr.jsonl) e meta.json;
  - se Vulnhuntr termina con errore, rilancia UNA volta (regola fissata
    prima dei risultati); dopo il secondo errore il caso conta come errore;
  - se il servizio risponde "rate limit" (429) aspetta e riprova senza che
    questo conti come tentativo; se non si sblocca, si ferma (si riprende
    rilanciando lo stesso comando: i casi completati vengono saltati).

Uso (dalla radice del progetto):
  python scripts/run_vulnhuntr.py --provider qwen   --rounds 1
  python scripts/run_vulnhuntr.py --provider gemini --rounds 10
Per Gemini la chiave deve essere nella variabile d'ambiente OPENAI_API_KEY.
"""
import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

PROVIDERS = {
    "qwen": {
        "OPENAI_BASE_URL": "http://localhost:11434/v1",
        "OPENAI_API_KEY": "ollama",
        "OPENAI_MODEL": "qwen-vuln",
        "pausa": 0,
        "timeout": 2700,  # 45 minuti per tentativo
    },
    "gemini": {
        "OPENAI_BASE_URL": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "OPENAI_MODEL": "gemini-3.1-flash-lite",
        "pausa": 6,  # secondi tra un caso e l'altro (limite 15 richieste/minuto)
        "timeout": 600,
    },
}
SEGNALI_RATE_LIMIT = ("RateLimitError", "rate-limited", "RESOURCE_EXHAUSTED", "429", "status code: 503", "status code: 502", "status code: 504")

def evita_sospensione(attiva):
    """Su Windows chiede di non andare in sospensione mentre lo script gira."""
    if os.name != "nt":
        return
    import ctypes
    ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
    ctypes.windll.kernel32.SetThreadExecutionState(
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED if attiva else ES_CONTINUOUS)


def leggi_ordine(percorso, giri):
    with open(percorso, newline="", encoding="utf-8") as f:
        return [r for r in csv.DictReader(f) if int(r["giro"]) <= giri]


def prepara_caso(radice, sorgente, riga, lavoro):
    """Cartella isolata con solo il caso (nome neutro) e app_runtime.py."""
    stem = riga["file"][:-3]  # case_NNNNN
    cartella = lavoro / stem
    if not (cartella / riga["file"]).exists():
        cartella.mkdir(parents=True, exist_ok=True)
        shutil.copy(sorgente / f"benchmark_test_{riga['caso']}.py", cartella / riga["file"])
        shutil.copy(sorgente / "app_runtime.py", cartella / "app_runtime.py")
    return stem, cartella


def esegui_una_volta(eseguibile, cartella_caso, nome_file, cartella_run, env, timeout):
    comando = [str(eseguibile), "-r", str(cartella_caso.resolve()), "-a", nome_file, "-l", "gpt", "-v"]
    t0 = time.time()
    try:
        p = subprocess.run(comando, cwd=cartella_run, env=env, capture_output=True,
                           timeout=timeout)
        codice, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        codice, out, err = "timeout", e.stdout or b"", e.stderr or b""
    durata = time.time() - t0
    return (codice, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), durata)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=PROVIDERS, required=True)
    ap.add_argument("--rounds", type=int, required=True, help="numero di giri da eseguire (1-10)")
    ap.add_argument("--order", default="config/case_order.csv")
    ap.add_argument("--source", default="external/BenchProctor/Benchmarks/standalone/python/flask/testcode")
    ap.add_argument("--vulnhuntr", default=None)
    ap.add_argument("--only", nargs="*", help="solo questi casi (es. 00020 00067), per prove")
    ap.add_argument("--base-url", default=None, help="sostituisce l'indirizzo del servizio (solo per prove)")
    ap.add_argument("--attesa-rate-limit", type=int, default=70, help="secondi di attesa dopo un errore 429")
    ap.add_argument("--nome-run", default=None, help="nome della cartella in results/runs (default: il provider); per le ripetizioni, es. gemini_rip1")
    ap.add_argument("--work-dir", default="work/cases", help="cartella dove copiare i casi (usa una diversa per ogni suite)")
    a = ap.parse_args()

    radice = Path.cwd()
    lavoro = radice / a.work_dir
    prov = PROVIDERS[a.provider]
    eseguibile = Path(a.vulnhuntr) if a.vulnhuntr else (
        radice / ".venv-vulnhuntr" / ("Scripts/vulnhuntr.exe" if os.name == "nt" else "bin/vulnhuntr"))
    eseguibile = eseguibile.resolve()
    if not eseguibile.exists():
        sys.exit(f"Vulnhuntr non trovato: {eseguibile}")

    env = os.environ.copy()
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
        # Vulnhuntr deve usare SOLO il suo ambiente (Python 3.10), non quello eventualmente
    # attivo nel terminale (es. Semgrep, Python 3.11, che la libreria parso non supporta).
    env["VIRTUAL_ENV"] = str(eseguibile.parent.parent)
    env["PATH"] = str(eseguibile.parent) + os.pathsep + env.get("PATH", "")
    for k in ("OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_API_KEY"):
        if k in prov:
            env[k] = prov[k]
    if a.base_url:
        env["OPENAI_BASE_URL"] = a.base_url
    if not env.get("OPENAI_API_KEY"):
        sys.exit("Imposta prima OPENAI_API_KEY (la chiave Gemini) in questo terminale.")

    righe = leggi_ordine(radice / a.order, a.rounds)
    if a.only:
        righe = [r for r in righe if r["caso"] in a.only]
    sorgente = radice / a.source
    base_run = radice / "results" / "runs" / (a.nome_run or a.provider)
    totale = len(righe)
    print(f"Provider: {a.provider} | modello: {env['OPENAI_MODEL']} | casi: {totale}")

    evita_sospensione(True)
    inizio = time.time()
    fatti = 0
    try:
        for i, riga in enumerate(righe, 1):
            stem, cartella_caso = prepara_caso(radice, sorgente, riga, lavoro)
            cartella_run = base_run / stem
            if (cartella_run / "meta.json").exists():
                print(f"[{i}/{totale}] {stem}: gia' completato, salto")
                continue
            cartella_run.mkdir(parents=True, exist_ok=True)

            tentativi, stato, durata_tot, attesa_rl = 0, "errore", 0.0, 0
            ultimo = None
            while tentativi < 2:
                tentativi += 1
                rate_limit_volte = 0
                while True:
                    print(f"[{i}/{totale}] {stem}: tentativo {tentativi} ...", flush=True)
                    codice, out, err, durata = esegui_una_volta(
                        eseguibile, cartella_caso, riga["file"], cartella_run, env, prov["timeout"])
                    durata_tot += durata
                    testo = out + err
                    if codice != 0 and any(s in testo for s in SEGNALI_RATE_LIMIT) and codice != "timeout":
                        rate_limit_volte += 1
                        if rate_limit_volte > 15:
                            print("Il limite di richieste non si e' sbloccato dopo 4 attese: mi fermo. "
                                  "Rilancia lo stesso comando piu' tardi (domani, se e' la quota giornaliera).")
                            return
                        print(f"   rate limit: attendo {a.attesa_rate_limit} s (volta {rate_limit_volte}/15)", flush=True)                        
                        attesa_rl += a.attesa_rate_limit
                        time.sleep(a.attesa_rate_limit)
                        continue
                    break
                ultimo = (codice, out, err)
                (cartella_run / f"stdout.tentativo{tentativi}.txt").write_text(out, encoding="utf-8")
                (cartella_run / f"stderr.tentativo{tentativi}.txt").write_text(err, encoding="utf-8")
                log = cartella_run / "vulnhuntr.log"
                if log.exists():
                    log.replace(cartella_run / f"vulnhuntr.tentativo{tentativi}.jsonl")
                if codice == 0:
                    stato = "ok"
                    break
                print(f"   errore (codice {codice}).", flush=True)
            codice, out, err = ultimo
            (cartella_run / "stdout.txt").write_text(out, encoding="utf-8")
            (cartella_run / "stderr.txt").write_text(err, encoding="utf-8")
            # il log dell'ultimo tentativo e' quello ufficiale
            ufficiale = cartella_run / f"vulnhuntr.tentativo{tentativi}.jsonl"
            if ufficiale.exists():
                shutil.copy(ufficiale, cartella_run / "vulnhuntr.jsonl")
            meta = {
                "caso": riga["caso"], "file": riga["file"], "categoria": riga["categoria"],
                "vulnerabile": riga["vulnerabile"], "giro": int(riga["giro"]),
                "provider": a.provider, "modello": env["OPENAI_MODEL"],
                "stato": stato, "tentativi": tentativi, "codice_uscita": codice,
                "secondi": round(durata_tot, 1), "secondi_attesa_rate_limit": attesa_rl,
                "fine": datetime.now().isoformat(timespec="seconds"),
            }
            (cartella_run / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            fatti += 1
            trascorso = time.time() - inizio
            mancanti = totale - i
            eta = (trascorso / fatti) * mancanti if fatti else 0
            print(f"   {stato} in {durata_tot:.0f} s | tempo stimato rimanente: {eta/60:.0f} min", flush=True)
            if prov["pausa"]:
                time.sleep(prov["pausa"])
    except KeyboardInterrupt:
        print("\nInterrotto. Il caso in corso non e' stato salvato: rilancia lo stesso comando per riprendere.")
    finally:
        evita_sospensione(False)
    print("Fine.")


main()