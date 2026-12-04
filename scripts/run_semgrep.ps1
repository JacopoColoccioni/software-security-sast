# Esegue Semgrep sui 360 casi flask e calcola i punteggi.
# Da lanciare dalla radice del progetto, con l'ambiente .venv-semgrep gia' creato.
$env:PYTHONUTF8 = "1"
$BP = "external\BenchProctor\Benchmarks\standalone\python"
New-Item -ItemType Directory -Force results\raw | Out-Null
.\.venv-semgrep\Scripts\semgrep.exe scan --config external\semgrep-rules\python --metrics off --disable-version-check --no-git-ignore --sarif --output results\raw\semgrep.sarif $BP\flask\testcode
$cats = "sqli,cmdi,codeinj,pathtraver,xss,ssrf"
.\.venv-semgrep\Scripts\python.exe $BP\score_sarif.py results\raw\semgrep.sarif $BP\flask\expectedresults-2026.12.01.csv --categories $cats | Out-File -Encoding utf8 results\semgrep_sample120.txt
.\.venv-semgrep\Scripts\python.exe $BP\score_sarif.py results\raw\semgrep.sarif $BP\flask\expectedresults-2026.12.01.csv | Out-File -Encoding utf8 results\semgrep_full360.txt
