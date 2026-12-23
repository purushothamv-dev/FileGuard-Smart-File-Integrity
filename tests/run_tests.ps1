$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "fileguard.exe"
$sample = Join-Path $root "sample_data"
$csv = Join-Path $PSScriptRoot "test-report.csv"

if (-not (Test-Path $exe)) {
    throw "fileguard.exe not found. Build the application first."
}

Write-Host "[1/4] Checking help output..."
$help = & $exe --help 2>&1 | Out-String
if ($help -notmatch "Usage:") {
    throw "Help output check failed."
}

Write-Host "[2/4] Scanning sample files..."
$out = & $exe $sample --csv $csv 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    throw "Scanner failed. $out"
}
if ($out -notmatch "Files scanned\s*:\s*4") {
    throw "Expected 4 scanned files."
}
if ($out -notmatch "Duplicate copies\s*:\s*1") {
    throw "Expected 1 duplicate copy."
}

Write-Host "[3/4] Checking CSV output..."
if (-not (Test-Path $csv)) {
    throw "CSV report was not created."
}
$csvText = Get-Content $csv -Raw
if ($csvText -notmatch "DUPLICATE" -or $csvText -notmatch "alpha-copy.txt") {
    throw "CSV duplicate verification failed."
}

Write-Host "[4/4] Checking invalid folder handling..."
$previousPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    & $exe (Join-Path $root "folder-that-does-not-exist") 2>$null
    $badExitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $previousPreference
}

if ($badExitCode -eq 0) {
    throw "Invalid folder should return a non-zero exit code."
}

Remove-Item $csv -Force -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "PASS: all 4 FileGuard checks succeeded." -ForegroundColor Green
