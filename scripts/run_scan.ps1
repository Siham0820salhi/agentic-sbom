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
    [string]$ScanId
)

$repo = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $repo "src\agenticsbom\cli.py"

if (-not (Test-Path $cli)) {
    Write-Host "La ligne de commande est introuvable : $cli" -ForegroundColor Red
    exit 1
}
if (-not $Path) {
    Write-Host "Usage : .\scriptsun_scan.ps1 -Path <dossier du projet> [-ScanId nom]" -ForegroundColor Yellow
    exit 2
}

$python = Join-Path $repo ".venv\Scripts\python.exe"
$arguments = @("-m", "agenticsbom.cli", "scan", "--path", $Path, "--allow-any-path")
if ($ScanId) { $arguments += @("--scan-id", $ScanId) }
& $python @arguments
exit $LASTEXITCODE
