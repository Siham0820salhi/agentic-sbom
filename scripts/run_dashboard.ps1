# Lancera le dashboard Streamlit quand il existera.
#
# Comme run_scan.ps1, ce script est présent et inopérant à dessein : il documente le
# point d'entrée prévu et dit ce qui manque.
#
# Interface prévue (tâches E9-* du backlog) :
#   .\scripts\run_dashboard.ps1

$repo = Split-Path -Parent $PSScriptRoot
$app = Join-Path $repo "dashboard\app.py"

if (-not (Test-Path $app)) {
    Write-Host "Lanceur introuvable : $app" -ForegroundColor Red
    exit 1
}

$scans = Join-Path $repo "output\scans"
if (-not (Test-Path $scans)) {
    Write-Host "Aucun scan n'a encore ete produit." -ForegroundColor Yellow
    Write-Host "Lancez d'abord :  .\scriptsun_scan.ps1 -Path <dossier du projet>"
    Write-Host "Le dashboard s'ouvrira quand meme, et vous dira la meme chose."
}

& (Join-Path $repo ".venv\Scripts\python.exe") -m streamlit run $app
exit $LASTEXITCODE
