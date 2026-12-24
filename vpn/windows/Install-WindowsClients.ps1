[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipWireGuard,
    [switch]$SkipOpenVPN
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
if (-not $wingetCmd -and -not $DryRun) {
    throw "winget is not available on this system. Install App Installer from Microsoft Store or install WireGuard and OpenVPN manually."
}

function Invoke-WingetInstall {
    param(
        [string]$PackageId,
        [string]$Label
    )
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would run: winget install --id $PackageId -e --accept-package-agreements --accept-source-agreements"
        return
    }
    Write-Host "Installing $Label ($PackageId) via winget..."
    & winget install --id $PackageId -e --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) {
        # -1978335189 (0x8A15002B) = already installed / no applicable upgrade
        Write-Warning "winget exited with code $LASTEXITCODE for $PackageId. Continuing to check installed binaries..."
    }
}

if (-not $SkipWireGuard) {
    Invoke-WingetInstall -PackageId 'WireGuard.WireGuard' -Label 'WireGuard for Windows'
}
if (-not $SkipOpenVPN) {
    Invoke-WingetInstall -PackageId 'OpenVPNTechnologies.OpenVPN' -Label 'OpenVPN Community Client'
}

Write-Host ""
Write-Host "=== Post-Install Verification ==="

$wgExePaths = @(
    "$env:ProgramFiles\WireGuard\wireguard.exe",
    "$env:ProgramFiles\WireGuard\wg.exe"
)
$foundWg = $false
foreach ($p in $wgExePaths) {
    if (Test-Path $p) {
        Write-Host "[OK] Found WireGuard binary: $p"
        $foundWg = $true
    }
}
if (-not $foundWg -and -not $SkipWireGuard) {
    Write-Warning "WireGuard binary not found in $env:ProgramFiles\WireGuard (check PATH or restart shell after install)."
}

$ovpnPaths = @(
    "$env:ProgramFiles\OpenVPN\bin\openvpn.exe",
    "${env:ProgramFiles(x86)}\OpenVPN\bin\openvpn.exe"
)
$ovpnExe = $null
foreach ($p in $ovpnPaths) {
    if (Test-Path $p) {
        $ovpnExe = $p
        break
    }
}

if ($ovpnExe) {
    Write-Host "[OK] Found OpenVPN binary: $ovpnExe"
    $verOut = & $ovpnExe --version 2>&1 | Out-String
    $firstLine = ($verOut -split "`r?`n" | Select-Object -First 1)
    Write-Host "OpenVPN version: $firstLine"
    $libLine = ($verOut -split "`r?`n" | Where-Object { $_ -match 'library versions:' } | Select-Object -First 1)
    if ($libLine) {
        Write-Host "OpenVPN libraries: $libLine"
        if ($libLine -match 'OpenSSL\s+([0-9]+)\.([0-9]+)') {
            $maj = [int]$Matches[1]
            $min = [int]$Matches[2]
            if (($maj -gt 3) -or ($maj -eq 3 -and $min -ge 5)) {
                Write-Host "[PASS] OpenSSL $maj.$min detected — native ML-KEM (X25519MLKEM768) supported!" -ForegroundColor Green
            }
            else {
                Write-Warning "OpenSSL $maj.$min detected (< 3.5). Upgrade to an OpenVPN 2.7+ build linked with OpenSSL 3.5+ for native ML-KEM support."
            }
        }
    }
}
elseif (-not $SkipOpenVPN) {
    Write-Warning "OpenVPN binary not found under $env:ProgramFiles\OpenVPN\bin."
}
