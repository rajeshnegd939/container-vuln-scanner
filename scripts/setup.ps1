# One-command local setup for Windows (Docker Desktop). Same as scripts/setup.sh.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\setup.ps1   [-Down]
param([switch]$Down)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if ($Down) {
    docker compose -f jenkins/docker-compose.yml down
    docker compose -f monitoring/docker-compose.yml down
    return
}

function New-Secret { -join ((48..57) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ }) }
New-Item -ItemType Directory -Force secrets | Out-Null
if (-not (Test-Path secrets/slack-webhook.txt) -or -not (Get-Content secrets/slack-webhook.txt -Raw)) {
    $hook = Read-Host "Slack incoming webhook URL (leave empty to skip Slack)"
    [IO.File]::WriteAllText("$PWD/secrets/slack-webhook.txt", $hook)
}
foreach ($n in "grafana-admin-password", "jenkins-admin-password") {
    if (-not (Test-Path "secrets/$n")) { [IO.File]::WriteAllText("$PWD/secrets/$n", (New-Secret)) }
}

$env:SLACK_WEBHOOK_FILE = "$PWD/secrets/slack-webhook.txt"
$env:GRAFANA_ADMIN_PASSWORD = (Get-Content secrets/grafana-admin-password -Raw).Trim()
$env:JENKINS_ADMIN_PASSWORD = (Get-Content secrets/jenkins-admin-password -Raw).Trim()

Write-Host "==> Building the scanner image"; docker build -q -t vuln-scanner:local .
Write-Host "==> Starting the monitoring stack"; docker compose -f monitoring/docker-compose.yml up -d
Write-Host "==> Starting Jenkins"; docker compose -f jenkins/docker-compose.yml up -d --build

Write-Host ""
Write-Host "Grafana      http://localhost:3000"
Write-Host "Prometheus   http://localhost:9090"
Write-Host "Alertmanager http://localhost:9093"
Write-Host "Jenkins      http://localhost:8080  (admin / secrets\jenkins-admin-password)"
