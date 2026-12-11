# Installe AgenticSBOM depuis zéro sur un poste Windows.
# Usage :  .\scripts\setup.ps1
# Idempotent : relancer le script ne casse rien.

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

Write-Host "Dépôt : $repo"

# 1. Interpréteur ----------------------------------------------------------
$python = "py"
$arguments = @("-3.11")
try {
    & $python @arguments -V | Out-Null
} catch {
    Write-Host "Python 3.11 est introuvable." -ForegroundColor Red
    Write-Host "Installez-le avec :  winget install --id Python.Python.3.11 -e"
    Write-Host "puis rouvrez PowerShell et relancez ce script."
    exit 1
}
Write-Host ("Interpréteur : " + (& $python @arguments -V))

# 2. Environnement virtuel -------------------------------------------------
if (-not (Test-Path ".venv")) {
    Write-Host "Création de l'environnement virtuel .venv"
    & $python @arguments -m venv .venv
} else {
    Write-Host "L'environnement .venv existe déjà"
}

$venvPython = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Write-Host "L'environnement .venv est incomplet. Supprimez-le et relancez." -ForegroundColor Red
    exit 1
}

# 3. Dépendances -----------------------------------------------------------
Write-Host "Installation du projet et de ses outils de test"
& $venvPython -m pip install --upgrade pip --quiet
& $venvPython -m pip install -e ".[dev]" --quiet
if ($LASTEXITCODE -ne 0) { Write-Host "Echec de l'installation." -ForegroundColor Red; exit 1 }

# 4. Fichier de configuration ---------------------------------------------
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Fichier .env créé à partir de .env.example (aucune clé n'est requise)"
}

# 5. Vérification ----------------------------------------------------------
Write-Host ""
Write-Host "Exécution de la suite de tests"
& $venvPython -m pytest -q
if ($LASTEXITCODE -ne 0) { Write-Host "Des tests échouent." -ForegroundColor Red; exit 1 }

Write-Host ""
Write-Host "Installation terminée." -ForegroundColor Green
Write-Host "Pour travailler :  .\.venv\Scripts\Activate.ps1"
Write-Host "Pour les tests  :  .\scripts\run_tests.ps1"
