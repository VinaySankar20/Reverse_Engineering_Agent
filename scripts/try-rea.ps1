<#
.SYNOPSIS
    Try every part of rea on the local demo site and say what passed.

.DESCRIPTION
    Steps:
      1. automatic tests (pytest) and lint (ruff)
      2. rea doctor (Chromium, fingerprints, Ollama, model)
      3. start the local demo site
      4. rea scan of the demo site, and a check of what it found
      5. a check that no fake secret from the demo site reached the reports
      6. rea list and rea report (rebuild the report from saved data)
      7. rea ask: one question to the AI agent      (skipped with -NoAI)
      8. rea guide: the rebuild guide               (facts only with -NoAI)
      9. stop the demo site and print a summary

    Only the local demo site is scanned; nothing on the internet is touched,
    apart from the local Ollama app on this computer.
    The scan is saved in your normal rea data folder (~/.rea) and becomes "latest".

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\try-rea.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\try-rea.ps1 -NoAI -SkipTests
#>
param(
    [switch]$NoAI,       # skip the steps that need Ollama
    [switch]$SkipTests,  # skip pytest and ruff
    [switch]$Open,       # open the HTML report at the end
    [int]$Port = 8765
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = Join-Path $root '.venv\Scripts\python.exe'
$rea = Join-Path $root '.venv\Scripts\rea.exe'
$baseUrl = "http://127.0.0.1:$Port/"
$results = New-Object System.Collections.ArrayList

function Add-Result([string]$name, [string]$status, [string]$note = '') {
    [void]$results.Add([pscustomobject]@{ Step = $name; Result = $status; Note = $note })
    $colour = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; SKIP = 'DarkGray' }[$status]
    Write-Host ("[{0}] {1} {2}" -f $status, $name, $note) -ForegroundColor $colour
}

function Write-Title([string]$text) {
    Write-Host ''
    Write-Host "=== $text ===" -ForegroundColor Cyan
}

if (-not (Test-Path $python) -or -not (Test-Path $rea)) {
    Write-Host "No .venv with rea found in $root. Create it first (see README, Install)." -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------- 1. tests
if ($SkipTests) {
    Add-Result 'pytest' 'SKIP' '(-SkipTests)'
    Add-Result 'ruff' 'SKIP' '(-SkipTests)'
} else {
    Write-Title '1. Automatic tests (takes a few minutes)'
    & $python -m pytest
    if ($LASTEXITCODE -eq 0) { Add-Result 'pytest' 'PASS' } else { Add-Result 'pytest' 'FAIL' "exit code $LASTEXITCODE" }

    Write-Title '1b. Lint'
    & $python -m ruff check src tests
    $lint = $LASTEXITCODE
    & $python -m ruff format --check src tests
    if ($lint -eq 0 -and $LASTEXITCODE -eq 0) { Add-Result 'ruff' 'PASS' } else { Add-Result 'ruff' 'FAIL' }
}

# ---------------------------------------------------------------- 2. doctor
Write-Title '2. rea doctor'
& $rea doctor
if ($LASTEXITCODE -eq 0) {
    Add-Result 'rea doctor' 'PASS'
} elseif ($NoAI) {
    Add-Result 'rea doctor' 'WARN' 'problems found (fine if they are only about Ollama, since -NoAI)'
} else {
    Add-Result 'rea doctor' 'WARN' 'problems found; AI steps may fail (re-run with -NoAI to skip them)'
}
Write-Host "(Use .\.venv\Scripts\rea.exe for rea commands, or run .\.venv\Scripts\Activate.ps1 first so plain 'rea' works.)"

# ---------------------------------------------------------------- 3. demo site
Write-Title "3. Start the demo site on $baseUrl"
$site = Start-Process -FilePath $python -ArgumentList '-m', 'tests.demo_site', $Port `
    -WorkingDirectory $root -WindowStyle Hidden -PassThru
$up = $false
for ($i = 0; $i -lt 30 -and -not $up; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $null = Invoke-WebRequest -Uri $baseUrl -UseBasicParsing -TimeoutSec 2
        $up = $true
    } catch { }
}
if (-not $up) {
    Add-Result 'demo site' 'FAIL' "did not start on port $Port (in use? try -Port 8799)"
    if (-not $site.HasExited) { Stop-Process -Id $site.Id -Force }
    $results | Format-Table -AutoSize
    exit 1
}
Add-Result 'demo site' 'PASS' "process $($site.Id)"

$scanId = $null
try {
    # ------------------------------------------------------------ 4. scan
    Write-Title '4. rea scan of the demo site'
    & $rea scan $baseUrl --delay 0.5 | Tee-Object -Variable scanLines
    $scanCode = $LASTEXITCODE
    $scanText = ($scanLines -join "`n")
    if ($scanText -match 'Scan (scan_[0-9a-f]+):') { $scanId = $Matches[1] }

    if ($scanCode -ne 0 -or -not $scanId) {
        Add-Result 'rea scan' 'FAIL' "exit code $scanCode"
        if ($scanText -match 'Chromium is not installed') {
            Write-Host ''
            Write-Host 'Chromium is missing. Install it from this terminal, then run this script again:' -ForegroundColor Yellow
            Write-Host '    .\.venv\Scripts\rea.exe setup --no-fingerprints' -ForegroundColor Yellow
        }
        Write-Host 'Skipping the remaining steps: they need a completed scan.' -ForegroundColor Yellow
        $scanId = $null
    } else {
        Add-Result 'rea scan' 'PASS' $scanId
        # The demo site has a known stack; check rea found the main parts.
        $expected = 'jQuery', 'React', 'Bootstrap', 'Nginx', 'Express'
        $missing = @($expected | Where-Object { $scanText -notmatch [regex]::Escape($_) })
        if ($missing.Count -eq 0) {
            Add-Result 'known stack found' 'PASS' ($expected -join ', ')
        } else {
            Add-Result 'known stack found' 'FAIL' ('missing: ' + ($missing -join ', '))
        }
    }

    if ($scanId) {
        $reportHtml = ($scanLines | Where-Object { $_ -like 'Report:*' } | Select-Object -First 1) -replace '^Report:\s*', ''
        $reportJson = ($scanLines | Where-Object { $_ -like 'JSON:*' } | Select-Object -First 1) -replace '^JSON:\s*', ''

        # -------------------------------------------------------- 5. secrets
        Write-Title '5. No fake secret in the reports'
        $check = @'
import sys
from pathlib import Path
from tests.fake_secrets import leaked_secrets
leaks = {p: leaked_secrets(Path(p).read_bytes()) for p in sys.argv[1:]}
bad = {p: v for p, v in leaks.items() if v}
print(bad if bad else 'no fake secrets found')
sys.exit(1 if bad else 0)
'@
        & $python -c $check $reportHtml $reportJson
        if ($LASTEXITCODE -eq 0) { Add-Result 'secrets masked' 'PASS' } else { Add-Result 'secrets masked' 'FAIL' 'a fake secret leaked' }

        # -------------------------------------------------------- 6. list / report
        Write-Title '6. rea list and rea report'
        & $rea list
        if ($LASTEXITCODE -eq 0) { Add-Result 'rea list' 'PASS' } else { Add-Result 'rea list' 'FAIL' }
        & $rea report $scanId
        if ($LASTEXITCODE -eq 0) { Add-Result 'rea report' 'PASS' } else { Add-Result 'rea report' 'FAIL' }

        # -------------------------------------------------------- 7. ask
        if ($NoAI) {
            Add-Result 'rea ask' 'SKIP' '(-NoAI)'
        } else {
            Write-Title '7. rea ask (the AI agent; about 10-30 seconds)'
            $q = 'Which JavaScript libraries does this site use, and which versions?'
            Write-Host "Question: $q"
            $askLines = & $rea ask $scanId $q
            $askCode = $LASTEXITCODE
            $askLines | ForEach-Object { Write-Host $_ }
            $askText = ($askLines -join "`n")
            if ($askCode -eq 0 -and $askText -match 'jQuery') {
                Add-Result 'rea ask' 'PASS' 'answer mentions jQuery, citations checked'
            } elseif ($askCode -eq 4) {
                Add-Result 'rea ask' 'WARN' 'answered, but the citation check flagged it'
            } elseif ($askCode -eq 0) {
                Add-Result 'rea ask' 'WARN' 'answered, but did not mention jQuery'
            } else {
                Add-Result 'rea ask' 'FAIL' "exit code $askCode (is Ollama running?)"
            }
        }

        # -------------------------------------------------------- 8. guide
        if ($NoAI) {
            Write-Title '8. rea guide --no-ai (facts only)'
            & $rea guide $scanId --no-ai
        } else {
            Write-Title '8. rea guide (with AI passages; about 1-2 minutes)'
            & $rea guide $scanId
        }
        switch ($LASTEXITCODE) {
            0 { Add-Result 'rea guide' 'PASS' }
            4 { Add-Result 'rea guide' 'WARN' 'written, but a passage was flagged by the check' }
            default { Add-Result 'rea guide' 'FAIL' "exit code $LASTEXITCODE" }
        }

        if ($Open -and $reportHtml -and (Test-Path $reportHtml)) { Invoke-Item $reportHtml }
    }
} finally {
    # ------------------------------------------------------------ 9. stop
    if (-not $site.HasExited) { Stop-Process -Id $site.Id -Force }
    Write-Host ''
    Write-Host 'Demo site stopped.'
}

Write-Title 'Summary'
$results | Format-Table -AutoSize
if ($scanId) {
    Write-Host "Scan id: $scanId   (now also 'latest')"
    Write-Host "Report:  $reportHtml"
    Write-Host "Try a chat yourself:  .\.venv\Scripts\rea.exe chat latest"
}
$failed = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
if ($failed -gt 0) {
    Write-Host "$failed step(s) failed." -ForegroundColor Red
    exit 1
}
Write-Host 'No failures.' -ForegroundColor Green
exit 0
