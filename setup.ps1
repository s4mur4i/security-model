<#
.SYNOPSIS
    Windows setup convenience wrapper (Phase 0 + venv activation).
    Mirrors `source setup.sh` on macOS/Linux without affecting Mac workflows.

.EXAMPLE
    .\setup.ps1
    .\setup.ps1 -CheckOnly
    .\setup.ps1 -SkipPip
#>
param(
    [switch]$CheckOnly,
    [switch]$SkipPip,
    [switch]$SkipTraining
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

$envLocal = Join-Path $RepoRoot ".env.local"
if (Test-Path $envLocal) {
    $loaded = @()
    foreach ($line in Get-Content $envLocal -Encoding UTF8) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith("#") -or ($t -notmatch "=")) { continue }
        if ($t.StartsWith("export ")) { $t = $t.Substring(7).Trim() }
        $parts = $t.Split("=", 2)
        $k = $parts[0].Trim()
        $v = $parts[1].Trim().Trim('"').Trim("'")
        if ($k -and $v -and -not (Get-Item "Env:$k" -ErrorAction SilentlyContinue)) {
            Set-Item "Env:$k" $v
            $loaded += $k
        }
    }
    if ($env:HF_TOKEN -and -not $env:HUGGING_FACE_HUB_TOKEN) {
        $env:HUGGING_FACE_HUB_TOKEN = $env:HF_TOKEN
    }
    if ($loaded.Count -gt 0) {
        Write-Host ("  [ok] Loaded .env.local keys: " + ($loaded -join ", ")) -ForegroundColor Green
    }
}

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $pyCmd) {
    Write-Error "Python 3.10-3.12 not found. Install via: winget install Python.Python.3.12"
    exit 1
}

$setupArgs = @((Join-Path $RepoRoot "scripts\setup_env.py"))
if ($CheckOnly)    { $setupArgs += "--check-only" }
if ($SkipPip)      { $setupArgs += "--skip-pip" }
if ($SkipTraining) { $setupArgs += "--skip-training" }

& $pyCmd.Source @setupArgs
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$activate = Join-Path $RepoRoot ".venv\Scripts\Activate.ps1"
if (-not $CheckOnly -and (Test-Path $activate)) {
    . $activate
    Write-Host "  [ok] Activated .venv in current PowerShell session." -ForegroundColor Green
}
