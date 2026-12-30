$ErrorActionPreference = 'Stop'

$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go) {
    throw 'Install Go from https://go.dev/dl/ and reopen PowerShell before running this script.'
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $projectRoot '.tool-venv\Scripts'
New-Item -ItemType Directory -Path $binDir -Force | Out-Null
$env:GOBIN = $binDir

$modules = @(
    'github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0',
    'github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1',
    'github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1',
    'github.com/projectdiscovery/katana/cmd/katana@v1.9.0',
    'github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.0',
    'github.com/owasp-amass/amass/v5/cmd/amass@v5.1.3',
    'github.com/tomnomnom/assetfinder@v0.1.1',
    'github.com/OJ/gobuster/v3@v3.8.2',
    'github.com/ffuf/ffuf/v2@v2.3.0',
    'github.com/lc/gau/v2/cmd/gau@v2.2.4',
    'github.com/jaeles-project/gospider@v1.1.6',
    'github.com/hakluke/hakrawler@v0.0.0-20261227123242-60cc1a3c8bb1'
)

foreach ($module in $modules) {
    Write-Host "Installing $module"
    & $go.Source install $module
    if ($LASTEXITCODE -ne 0) { throw "Go installation failed for $module" }
}

Write-Host "Go adapters installed into $binDir"
Write-Host 'Run scripts\install-python-adapters.ps1 for the Python CLI adapters.'
