# Starts the alert service and the Streamlit app on this computer only.
# Usage:  .\start_demo.ps1 [-Tunnel]      (-Tunnel additionally starts ngrok for the WhatsApp webhook)
# Reads settings from .env in this folder. Nothing in this script contains a secret.
param([switch]$Tunnel)
$ProjectDir = $PSScriptRoot
$Python     = Join-Path $ProjectDir ".venv\Scripts\python.exe"
if (-not (Test-Path (Join-Path $ProjectDir ".env"))) { throw "Create .env from .env.example first." }
if (-not (Test-Path $Python)) { throw "Create the virtual environment first (see SETUP.md)." }

$loadEnv = "Get-Content .env | ForEach-Object { if (`$_ -match '^\s*([^#][^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable(`$matches[1].Trim(), `$matches[2].Trim(), 'Process') } }"

if ($Tunnel) {
    $Ngrok = $env:NGROK_EXE; $Domain = $env:NGROK_DOMAIN
    if (-not $Ngrok -or -not $Domain) { throw "Set NGROK_EXE and NGROK_DOMAIN environment variables to use -Tunnel." }
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "& '$Ngrok' http --url=$Domain 8000"
    Start-Sleep -Seconds 2
}
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectDir'; $loadEnv; & '$Python' alert_service.py --host 127.0.0.1 --port 8000"
Start-Sleep -Seconds 2
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectDir'; $loadEnv; & '$Python' -m streamlit run app.py --server.address 127.0.0.1"
Write-Host "ProfiLock started. Open http://127.0.0.1:8501"
