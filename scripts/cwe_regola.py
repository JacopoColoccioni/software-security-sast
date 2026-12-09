"""Per alcuni casi mostra ogni regola scattata con le CWE che dichiara.

Uso: python cwe_regola.py <semgrep.sarif> <caso1> <caso2> ...
"""
import json
import re
import sys

sarif = json.load(open(sys.argv[1], encoding="utf-8"))
richiesti = sys.argv[2:]
regole = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"].get("rules", [])}
visti = set()
for ris in sarif["runs"][0]["results"]:
    uri = ris["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    m = re.search(r"benchmark_test_(\d+)", uri)
    if not m or m.group(1) not in richiesti:
        continue
    rid = ris["ruleId"]
    if (m.group(1), rid) in visti:
        continue
    visti.add((m.group(1), rid))
    prop = regole.get(rid, {}).get("properties", {}) | ris.get("properties", {})
    cwe = prop.get("cwe") or [t for t in prop.get("tags", []) if "CWE" in str(t)]
    print(m.group(1), rid.split(".")[-1], "| CWE:", cwe)