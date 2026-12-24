[CmdletBinding()]
param(
    [string]$WireGuardConfigPath,
    [string]$OpenVPNConfigPath,
    [string]$OpenVPNLogPath,
    [switch]$OfflineAudit
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$profilesDir = Join-Path $repoRoot 'profiles'

if (-not $WireGuardConfigPath -and (Test-Path $profilesDir)) {
    $wgCandidate = Get-ChildItem -Path $profilesDir -Filter '*-wg.conf' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($wgCandidate) { $WireGuardConfigPath = $wgCandidate.FullName }
}
if (-not $OpenVPNConfigPath -and (Test-Path $profilesDir)) {
    $ovpnCandidate = Get-ChildItem -Path $profilesDir -Filter '*-pq.ovpn' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ovpnCandidate) { $OpenVPNConfigPath = $ovpnCandidate.FullName }
}

$failures = New-Object System.Collections.Generic.List[string]
$checkedAny = $false

function Add-Check {
    param([bool]$Passed, [string]$Label)
    if ($Passed) {
        Write-Host "[PASS] $Label" -ForegroundColor Green
    }
    else {
        Write-Host "[FAIL] $Label" -ForegroundColor Red
        $failures.Add($Label)
    }
}

if ($WireGuardConfigPath) {
    $checkedAny = $true
    Write-Host "=== Auditing WireGuard Profile: $WireGuardConfigPath ==="
    if (-not (Test-Path $WireGuardConfigPath)) {
        Add-Check -Passed $false -Label "WireGuard config exists ($WireGuardConfigPath)"
    }
    else {
        $wgRaw = [System.IO.File]::ReadAllText($WireGuardConfigPath, [System.Text.Encoding]::UTF8)
        $hasPriv = $wgRaw -match '(?m)^PrivateKey\s*=\s*[A-Za-z0-9+/]{43}=\s*$'
        $hasPub = $wgRaw -match '(?m)^PublicKey\s*=\s*[A-Za-z0-9+/]{43}=\s*$'
        $hasDns = $wgRaw -match '(?m)^DNS\s*=\s*.+$'
        $hasFullTunnel = $wgRaw -match '(?m)^AllowedIPs\s*=.*0\.0\.0\.0/0'

        $pskValid = $false
        if ($wgRaw -match '(?m)^PresharedKey\s*=\s*([A-Za-z0-9+/]{43}=)\s*$') {
            try {
                $decoded = [System.Convert]::FromBase64String($Matches[1])
                if ($decoded.Length -eq 32) { $pskValid = $true }
            }
            catch {
                $pskValid = $false
            }
        }

        Add-Check -Passed $hasPriv -Label 'WireGuard: Client PrivateKey is valid 32-byte key'
        Add-Check -Passed $hasPub -Label 'WireGuard: Server PublicKey is valid 32-byte key'
        Add-Check -Passed $pskValid -Label 'WireGuard: 256-bit PresharedKey (PQ confidentiality layer) present and valid'
        Add-Check -Passed $hasFullTunnel -Label 'WireGuard: Full-tunnel AllowedIPs includes 0.0.0.0/0'
        Add-Check -Passed $hasDns -Label 'WireGuard: DNS configured to prevent DNS leaks'
    }
}

if ($OpenVPNConfigPath) {
    $checkedAny = $true
    Write-Host "=== Auditing OpenVPN Profile: $OpenVPNConfigPath ==="
    if (-not (Test-Path $OpenVPNConfigPath)) {
        Add-Check -Passed $false -Label "OpenVPN config exists ($OpenVPNConfigPath)"
    }
    else {
        $ovpnRaw = [System.IO.File]::ReadAllText($OpenVPNConfigPath, [System.Text.Encoding]::UTF8)
        $hasTls13 = $ovpnRaw -match '(?m)^tls-version-min\s+1\.3\s*$'
        $hasMlKem = $ovpnRaw -match '(?m)^tls-groups\s+.*(X25519MLKEM768|SecP384r1MLKEM1024)'
        $hasCipher = $ovpnRaw -match '(?m)^data-ciphers\s+.*AES-256-GCM'
        $noLegacyCbc = -not ($ovpnRaw -match '(?m)^data-ciphers\s+.*(-CBC|AES-128)')
        $hasTlsCrypt = ($ovpnRaw -match '<tls-crypt>') -and ($ovpnRaw -match '</tls-crypt>')
        $hasBlockDns = $ovpnRaw -match '(?m)^block-outside-dns\s*$'
        $hasRemoteCertTls = $ovpnRaw -match '(?m)^remote-cert-tls\s+server\s*$'

        Add-Check -Passed $hasTls13 -Label 'OpenVPN: tls-version-min 1.3 enforced'
        Add-Check -Passed $hasMlKem -Label 'OpenVPN: Hybrid PQ group (X25519MLKEM768 / SecP384r1MLKEM1024) configured'
        Add-Check -Passed ($hasCipher -and $noLegacyCbc) -Label 'OpenVPN: 256-bit AEAD data-ciphers (AES-256-GCM) without legacy/128-bit fallback'
        Add-Check -Passed $hasTlsCrypt -Label 'OpenVPN: Inline <tls-crypt> pre-handshake wrapping present'
        Add-Check -Passed $hasBlockDns -Label 'OpenVPN: Windows block-outside-dns leak protection present'
        Add-Check -Passed $hasRemoteCertTls -Label 'OpenVPN: remote-cert-tls server verification present'
    }
}

if (-not $checkedAny) {
    Write-Warning "No profiles found in $profilesDir and no -WireGuardConfigPath / -OpenVPNConfigPath specified."
    $failures.Add('No VPN profiles provided or found to audit')
}

if (-not $OfflineAudit) {
    Write-Host "=== Checking Live Windows VPN Adapters & OpenVPN Logs ==="
    $wgServices = Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }
    if ($wgServices) {
        foreach ($s in $wgServices) {
            Write-Host "[ACTIVE] WireGuard service running: $($s.Name)" -ForegroundColor Green
        }
    }
    else {
        Write-Host "[INFO] No active WireGuard tunnel service detected."
    }

    $ovpnSvcs = Get-Service -Name '*OpenVPN*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }
    if ($ovpnSvcs) {
        foreach ($s in $ovpnSvcs) {
            Write-Host "[ACTIVE] OpenVPN service running: $($s.Name)" -ForegroundColor Green
        }
    }

    if (-not $OpenVPNLogPath) {
        $defaultLogDir = Join-Path $env:USERPROFILE 'OpenVPN\log'
        if (Test-Path $defaultLogDir) {
            $latestLog = Get-ChildItem -Path $defaultLogDir -Filter '*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($latestLog) { $OpenVPNLogPath = $latestLog.FullName }
        }
    }
    if ($OpenVPNLogPath -and (Test-Path $OpenVPNLogPath)) {
        $logContent = [System.IO.File]::ReadAllText($OpenVPNLogPath, [System.Text.Encoding]::UTF8)
        if ($logContent -match 'MLKEM') {
            Write-Host "[PASS] OpenVPN log confirms ML-KEM group negotiation ($OpenVPNLogPath)" -ForegroundColor Green
        }
        else {
            Write-Warning "OpenVPN log ($OpenVPNLogPath) does not show MLKEM yet (ensure verb >= 4 and OpenSSL 3.5+)."
        }
    }
}

if ($failures.Count -gt 0) {
    Write-Host ""
    Write-Host "Audit finished with $($failures.Count) failure(s)." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "All post-quantum profile checks passed." -ForegroundColor Green
exit 0
