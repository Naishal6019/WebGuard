$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonLauncher = Get-Command py -ErrorAction SilentlyContinue
if (-not $pythonLauncher) {
    throw 'Python 3.11 is required. Install Python 3.11, then rerun this script.'
}

$pythonVersion = & $pythonLauncher.Source -3.11 -c 'import sys; print(sys.version_info[:2] >= (3, 11))'
if ($LASTEXITCODE -ne 0 -or $pythonVersion.Trim() -ne 'True') {
    throw 'Python 3.11 is required. Install Python 3.11, then rerun this script.'
}

$toolVenv = Join-Path $projectRoot '.tool-venv'
$fierceVenv = Join-Path $projectRoot '.fierce-venv'
if (-not (Test-Path (Join-Path $toolVenv 'Scripts\python.exe'))) {
    & $pythonLauncher.Source -3.11 -m venv $toolVenv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create .tool-venv.' }
}
if (-not (Test-Path (Join-Path $fierceVenv 'Scripts\python.exe'))) {
    & $pythonLauncher.Source -3.11 -m venv $fierceVenv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create .fierce-venv.' }
}

$toolPython = Join-Path $toolVenv 'Scripts\python.exe'
$fiercePython = Join-Path $fierceVenv 'Scripts\python.exe'
& $toolPython -m pip install --disable-pip-version-check 'sslyze==7.1.0' 'wafw00f==2.4.2' 'dirsearch==0.5.0'
if ($LASTEXITCODE -ne 0) { throw 'Installing SSLyze, WAFW00F, and dirsearch failed.' }
& $fiercePython -m pip install --disable-pip-version-check 'fierce==1.6.0'
if ($LASTEXITCODE -ne 0) { throw 'Installing Fierce failed.' }

Write-Host 'Python CLI adapters installed into project-local environments.'
Write-Host 'Refresh WebGuard and check Recon Tools for detected adapters.'
