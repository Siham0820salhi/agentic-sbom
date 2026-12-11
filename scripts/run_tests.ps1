# Exécute la suite de tests.
# Usage :
#   .\scripts\run_tests.ps1                     toute la suite
#   .\scripts\run_tests.ps1 tests\security      un dossier ou un fichier
#   .\scripts\run_tests.ps1 -Detailed           détail test par test
#   .\scripts\run_tests.ps1 -Live               inclut les tests qui appellent le réseau
# Les tests marqués `live` sont exclus par défaut (voir pyproject.toml).

param(
    [switch]$Detailed,
    [switch]$Live,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Target
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

$venvPython = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Write-Host "L'environnement .venv est absent. Lancez d'abord :  .\scripts\setup.ps1" -ForegroundColor Red
    exit 1
}

$arguments = @("-m", "pytest")
if ($Detailed) { $arguments += "-v" } else { $arguments += "-q" }
if ($Live) { $arguments += @("-m", "live or not live") }
$arguments += "-rs"                      # affiche le motif des tests ignorés
if ($Target) { $arguments += $Target }

& $venvPython @arguments
exit $LASTEXITCODE
