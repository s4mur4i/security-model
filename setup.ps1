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
