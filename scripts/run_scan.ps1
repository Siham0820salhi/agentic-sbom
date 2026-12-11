# Lancera un scan quand la ligne de commande existera.
#
# Ce script est volontairement présent et volontairement inopérant : il documente le
# point d'entrée prévu et répond clairement, au lieu de laisser quelqu'un chercher
# pourquoi `agenticsbom scan` est introuvable.
#
# Interface prévue (tâche E7-02 du backlog) :
#   .\scripts\run_scan.ps1 -Path C:\projects\demo [-LlmMode off] [-StopAfter a2]

param(
    [string]$Path,
    [string]$LlmMode = "off",
    [string]$StopAfter
)

$repo = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $repo "src\agenticsbom\cli.py"

if (-not (Test-Path $cli)) {
    Write-Host "Le scan n'est pas encore implémenté." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Ce qu'il manque, dans l'ordre du backlog (docs/step11_backlog.md) :"
    Write-Host "  E6-01 a E6-06  le graphe LangGraph avec des noeuds factices"
    Write-Host "  E1-01, E1-02   client HTTP, limiteur de debit et cache"
    Write-Host "  E2-*           agent 1 : inventaire et SBOM"
    Write-Host "  E3-*           agent 2 : vulnerabilites"
    Write-Host "  E7-01, E7-02   sortie JSON et commande 'agenticsbom scan'"
    Write-Host ""
    Write-Host "Etat detaille des fonctionnalites : FEATURES.md"
    exit 1
}

& (Join-Path $repo ".venv\Scripts\python.exe") -m agenticsbom.cli scan `
    --path $Path --llm-mode $LlmMode @(if ($StopAfter) { "--stop-after", $StopAfter })
exit $LASTEXITCODE
