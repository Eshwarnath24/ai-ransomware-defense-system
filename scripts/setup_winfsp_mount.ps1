<#
.SYNOPSIS
    Provisions and seeds the protected Windows WinFsp user-corpus backing store
    and resolves an available drive letter dynamically (mirrors setup_loopback_mount.sh).
#>
param(
    [string]$BackingDir = "",
    [int]$NumFiles = 25,
    [string]$DriveLetter = ""
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir

if ([string]::IsNullOrWhiteSpace($BackingDir)) {
    $BackingDir = Join-Path $env:LOCALAPPDATA "ards_winfsp_backing"
}

if (-not (Test-Path $BackingDir)) {
    New-Item -ItemType Directory -Path $BackingDir -Force | Out-Null
}

# Dynamically locate a free drive letter if not explicitly specified (prefer Z..M)
if ([string]::IsNullOrWhiteSpace($DriveLetter)) {
    $used = (Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name.ToUpper() })
    foreach ($candidate in @('Z','Y','X','W','V','U','T','S','R','Q','P','N','M')) {
        if ($used -notcontains $candidate) {
            $DriveLetter = "${candidate}:"
            break
        }
    }
}

$PyBin = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PyBin)) {
    $PyBin = "python"
}

$SeedCode = @"
from pathlib import Path
from src.stage_8_harness.sandbox_manager import SandboxManager

sm = SandboxManager(sandbox_dir=Path(r'''$BackingDir'''))
files = sm.setup(num_files=$NumFiles)
print(f'[*] Seeded {len(files)} corpus files in {sm.sandbox_dir}')
"@

Push-Location $ProjectRoot
try {
    & $PyBin -c $SeedCode
} finally {
    Pop-Location
}

Write-Host "[*] WinFsp BackingDir : $BackingDir"
Write-Host "[*] Suggested Mount   : $DriveLetter"
Write-Host "[*] Verify binary     : collector\build\Release\winfsp_sensor.exe --self-test"
