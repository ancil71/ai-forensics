# ==============================================================================
# scripts/demo.ps1 - Windows PowerShell Demo Script
# AI-Based Digital Forensics & Cyber Incident Reconstruction
# CSE 415 Group 13 · College of Engineering Cherthala
# ==============================================================================
param(
    [string]$Case = "demo_case",
    [int]$Port = 5000,
    [switch]$SkipPipeline
)

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host " AI-Based Digital Forensics & Cyber Incident Reconstruction (LogDLR)" -ForegroundColor Cyan
Write-Host " CSE 415 Group 13 - College of Engineering Cherthala" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "[NOTICE] Anomalies are investigation leads, not proof of an attack." -ForegroundColor Yellow
Write-Host "[NOTICE] Reconstructions are probable interpretations requiring human validation." -ForegroundColor Yellow
Write-Host ""

# Ensure working directory is the ai-forensics repository root
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

# 1. Resolve Python executable
$PYTHON = "python"
if (Test-Path ".\venv\Scripts\python.exe") {
    $PYTHON = ".\venv\Scripts\python.exe"
    Write-Host "[*] Using virtual environment Python: $PYTHON" -ForegroundColor Green
} else {
    Write-Host "[*] Using system Python: $PYTHON" -ForegroundColor Yellow
}

# 2. Run / verify pipeline unless skipped
if (-not $SkipPipeline) {
    Write-Host "`n[*] Verifying forensic pipeline for case '$Case'..." -ForegroundColor Cyan
    & $PYTHON -m forensics run-all --config configs/default.yaml --case $Case
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[-] Pipeline execution failed with exit code $LASTEXITCODE" -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

# 3. Launch Dashboard
Write-Host "`n==============================================================================" -ForegroundColor Green
Write-Host " Launching Forensic Investigation Dashboard on http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host " Default Investigator Credentials:" -ForegroundColor Green
Write-Host "   - Username: admin         | Password: Admin123!        (Role: admin)" -ForegroundColor White
Write-Host "   - Username: investigator  | Password: Investigate123!  (Role: investigator)" -ForegroundColor White
Write-Host "   - Username: analyst       | Password: Analyst123!      (Role: analyst)" -ForegroundColor White
Write-Host " Press Ctrl+C in this terminal to stop the server." -ForegroundColor Green
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host ""

& $PYTHON -m forensics serve --config configs/default.yaml --port $Port
