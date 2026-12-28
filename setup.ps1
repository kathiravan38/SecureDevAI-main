<#
Sets up SecureDev AI on a Windows PC. Safe to run again: it skips what is already there.

    powershell -ExecutionPolicy Bypass -File .\setup.ps1

Options:
    -NoAI              Do not require Ollama or download the AI model
    -UpdateDatabases   Download the newest OSV vulnerability databases
#>
param([switch]$NoAI, [switch]$UpdateDatabases)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # downloads are much faster without the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-Location $PSScriptRoot

$Model = 'qwen3:4b-instruct-2507-q4_K_M'

function Write-Step($Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }
function Assert-Success($What) { if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." } }

# Downloads next to the final file first, so a broken download is never used.
function Save-Download($Url, $Path, $Sha256) {
    New-Item -ItemType Directory -Force (Split-Path $Path) | Out-Null
    $part = "$Path.part"
    Write-Host "Downloading $Url"
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $part
    if ($Sha256 -and (Get-FileHash $part -Algorithm SHA256).Hash -ne $Sha256) {
        Remove-Item $part
        throw "The downloaded file does not match the official release: $Url"
    }
    Move-Item -Force $part $Path
}

Write-Step 'Checking the programs you need'
$missing = @()
$python = $null
$ErrorActionPreference = 'Continue'   # a launcher without Python only prints an error
foreach ($launcher in 'python', 'py') {
    if (-not $python -and (Get-Command $launcher -ErrorAction SilentlyContinue)) {
        $found = & $launcher -c 'import sys; print(sys.executable if sys.version_info >= (3, 10) else str())' 2>$null
        if ($LASTEXITCODE -eq 0 -and $found) { $python = $found }
    }
}
$ErrorActionPreference = 'Stop'
if (-not $python) { $missing += 'winget install -e --id Python.Python.3.13' }

$nodeOk = $false
if (Get-Command node -ErrorAction SilentlyContinue) {
    $nodeOk = [version]((& node --version).TrimStart('v')) -ge [version]'20.11.0'
}
if (-not $nodeOk) { $missing += 'winget install -e --id OpenJS.NodeJS.LTS' }
if (-not $NoAI -and -not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    $missing += 'winget install -e --id Ollama.Ollama'
}

if ($missing) {
    Write-Host 'Some programs are missing or too old. Run these commands, open a NEW PowerShell window,' -ForegroundColor Yellow
    Write-Host 'then run this script again:' -ForegroundColor Yellow
    $missing | ForEach-Object { Write-Host "    $_" }
    exit 1
}
Write-Host 'Python, Node.js and Ollama are ready.'

Write-Step 'Python packages (.ve_SecureDev)'
$venv = '.\.ve_SecureDev\Scripts\python.exe'
if (-not (Test-Path $venv)) { & $python -m venv .ve_SecureDev; Assert-Success 'Creating the virtual environment' }
& $venv -m pip install --disable-pip-version-check -r requirements.txt
Assert-Success 'Installing the Python packages'

Write-Step 'Security scanners (Tools)'
if (-not (Test-Path .\Tools\osv-scanner_windows_amd64.exe)) {
    Save-Download 'https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_windows_amd64.exe' `
        "$PSScriptRoot\Tools\osv-scanner_windows_amd64.exe" 'ab2fb619a98d3288f99d275e4076054abf70d0acdc79b27a88c083533d2aed47'
}
if (-not (Test-Path .\Tools\gitleaks.exe)) {
    $zip = "$PSScriptRoot\Tools\gitleaks.zip"
    Save-Download 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip' `
        $zip 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e'
    $folder = "$PSScriptRoot\Tools\gitleaks-unzipped"
    Expand-Archive -Force $zip $folder
    Move-Item -Force "$folder\gitleaks.exe" .\Tools\gitleaks.exe
    Remove-Item -Recurse -Force $folder, $zip
}
Write-Host 'OSV-Scanner and Gitleaks are ready.'

Write-Step 'OSV vulnerability databases (osv-databases)'
foreach ($name in 'PyPI', 'Maven') {
    $path = "$PSScriptRoot\osv-databases\osv-scalibr\$name\all.zip"
    if ($UpdateDatabases -or -not (Test-Path $path)) {
        Save-Download "https://osv-vulnerabilities.storage.googleapis.com/$name/all.zip" $path
    }
}
Write-Host 'The databases are ready.'

Write-Step 'Web page packages (frontend)'
Push-Location frontend
try { & npm.cmd ci --no-audit --no-fund; Assert-Success 'Installing the web page packages' } finally { Pop-Location }

if (-not $NoAI) {
    Write-Step "AI model ($Model)"
    & ollama pull $Model
    Assert-Success 'Downloading the AI model. Start the Ollama app and try again; that step'
}

Write-Host "`nSetup finished. To start the web page:" -ForegroundColor Green
Write-Host '    cd frontend'
Write-Host '    npm run dev'
Write-Host 'Then open http://localhost:5173'
