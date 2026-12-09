"""Elenca, per alcuni casi, le regole di Semgrep che sono scattate (id breve).

Uso: python regole_per_caso.py <semgrep.sarif> <caso1> <caso2> ...
"""
import json
import re
import sys
from collections import defaultdict

sarif = json.load(open(sys.argv[1], encoding="utf-8"))
richiesti = sys.argv[2:]
trovate = defaultdict(set)
for r in sarif["runs"][0]["results"]:
    uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    m = re.search(r"benchmark_test_(\d+)", uri)
    if m and m.group(1) in richiesti:
        trovate[m.group(1)].add(r["ruleId"].split(".")[-1])
for caso in richiesti:
    print(caso, "->", ", ".join(sorted(trovate[caso])) or "nessuna regola")