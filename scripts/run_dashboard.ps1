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
    Write-Host "Le dashboard n'est pas encore implémenté." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Ce qu'il manque, dans l'ordre du backlog (docs/step11_backlog.md) :"
    Write-Host "  E7-03, E7-04   stockage SQLite en mode WAL (ecriture et lecture)"
    Write-Host "  E7-06          generateur de scans synthetiques (le dashboard se"
    Write-Host "                 construit sur ces donnees, sans scan reel)"
    Write-Host "  E8-*           couche insights : libelles, severite, KPI"
    Write-Host "  E9-01 a E9-12  les pages Streamlit"
    Write-Host ""
    Write-Host "Conception complete : docs/step8_dashboard_design.md"
    Write-Host "Etat des fonctionnalites : FEATURES.md"
    exit 1
}

& (Join-Path $repo ".venv\Scripts\python.exe") -m streamlit run $app
exit $LASTEXITCODE
