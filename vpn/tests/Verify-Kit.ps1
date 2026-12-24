[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $testRoot
$windowsDir = Join-Path $repoRoot 'windows'
$serverDir = Join-Path $repoRoot 'server'

$passed = 0
$failed = 0

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )
    if ($Condition) {
        Write-Host "[PASS] $Message" -ForegroundColor Green
        $script:passed++
    }
    else {
        Write-Host "[FAIL] $Message" -ForegroundColor Red
        $script:failed++
    }
}

Write-Host "=== 1. PowerShell 5.1 AST Syntax Check ==="
$psFiles = @()
$psFiles += Get-ChildItem -Path $windowsDir -Filter '*.ps1'
$psFiles += Get-ChildItem -Path $testRoot -Filter '*.ps1'
Assert-True ($psFiles.Count -ge 6) "Found $($psFiles.Count) PowerShell scripts to AST-parse"
foreach ($pf in $psFiles) {
    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($pf.FullName, [ref]$tokens, [ref]$parseErrors) | Out-Null
    $errCount = 0
    if ($null -ne $parseErrors) { $errCount = $parseErrors.Count }
    Assert-True ($errCount -eq 0) "AST parse clean: $($pf.Name)"
}

Write-Host ""
Write-Host "=== 2. Linux Bash Scripts Formatting & Structure Check ==="
$shFiles = Get-ChildItem -Path $serverDir -Filter '*.sh'
Assert-True ($shFiles.Count -eq 5) "Found all 5 server/*.sh scripts"
foreach ($sf in $shFiles) {
    $bytes = [System.IO.File]::ReadAllBytes($sf.FullName)
    $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $hasCr = ($bytes -contains 13)
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    $lines = $text -split "`n"

    Assert-True (-not $hasBom) "$($sf.Name): No UTF-8 BOM"
    Assert-True (-not $hasCr) "$($sf.Name): LF-only line endings (0 CR bytes)"
    Assert-True ($lines[0] -eq '#!/usr/bin/env bash') "$($sf.Name): Starts with #!/usr/bin/env bash"
    Assert-True ($text -match '(?m)^set -euo pipefail$') "$($sf.Name): Enforces set -euo pipefail"

    # Strip heredocs before counting if/fi and case/esac
    $outsideLines = New-Object System.Collections.Generic.List[string]
    $heredocEnd = $null
    foreach ($ln in $lines) {
        if ($null -ne $heredocEnd) {
            if ($ln.Trim() -eq $heredocEnd) { $heredocEnd = $null }
            continue
        }
        if ($ln -match "<<-?'?([A-Za-z0-9_]+)'?\s*$") {
            $heredocEnd = $Matches[1]
        }
        $outsideLines.Add($ln)
    }
    $outsideText = $outsideLines -join "`n"
    $ifCount = ([regex]::Matches($outsideText, '(?m)(?:^|[;\s])if\s')).Count
    $fiCount = ([regex]::Matches($outsideText, '(?m)(?:^|[;\s])fi(?:$|[;\s])')).Count
    $caseCount = ([regex]::Matches($outsideText, '(?m)(?:^|[;\s])case\s')).Count
    $esacCount = ([regex]::Matches($outsideText, '(?m)(?:^|[;\s])esac(?:$|[;\s])')).Count

    Assert-True ($ifCount -eq $fiCount) "$($sf.Name): Balanced if/fi ($ifCount/$fiCount)"
    Assert-True ($caseCount -eq $esacCount) "$($sf.Name): Balanced case/esac ($caseCount/$esacCount)"
}

Write-Host ""
Write-Host "=== 3. config.example.json Schema Check ==="
$cfgPath = Join-Path $repoRoot 'config.example.json'
$cfg = Get-Content -Path $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-True ($null -ne $cfg.vpsHost) "config.example.json has vpsHost"
Assert-True ($cfg.vpsPort -eq 22) "config.example.json has vpsPort = 22"
Assert-True ($cfg.vpsUser -eq 'root') "config.example.json has vpsUser = root"
Assert-True ($null -ne $cfg.sshKeyPath) "config.example.json has sshKeyPath"
Assert-True ($cfg.clientName -eq 'windows-pc') "config.example.json has clientName = windows-pc"
Assert-True ($cfg.dnsServers.Count -ge 1) "config.example.json has dnsServers"
Assert-True ($cfg.wireguard.port -eq 51820) "config.example.json has wireguard.port = 51820"
Assert-True ($cfg.openvpn.tlsGroups -match 'X25519MLKEM768') "config.example.json has openvpn.tlsGroups with X25519MLKEM768"
Assert-True ($cfg.openvpn.renegSec -eq 1800) "config.example.json has openvpn.renegSec = 1800"
Assert-True ($cfg.rosenpassPort -eq 9999) "config.example.json has rosenpassPort = 9999"

Write-Host ""
Write-Host "=== 4. New-PQKey.ps1 CSPRNG Key Generation Check ==="
$newKeyScript = Join-Path $windowsDir 'New-PQKey.ps1'
$keySet = New-Object 'System.Collections.Generic.HashSet[string]'
$allValid32 = $true
for ($i = 0; $i -lt 20; $i++) {
    $k = (& $newKeyScript -Format Base64).Trim()
    $null = $keySet.Add($k)
    try {
        $raw = [System.Convert]::FromBase64String($k)
        if ($raw.Length -ne 32) { $allValid32 = $false }
    }
    catch {
        $allValid32 = $false
    }
}
Assert-True $allValid32 "New-PQKey.ps1 -Format Base64 produces valid 32-byte keys (20/20)"
Assert-True ($keySet.Count -eq 20) "New-PQKey.ps1 produces 20/20 unique keys"

$hexKey = (& $newKeyScript -Format Hex).Trim()
Assert-True ($hexKey -match '^[0-9a-f]{64}$') "New-PQKey.ps1 -Format Hex produces 64 lowercase hex chars"

Write-Host ""
Write-Host "=== 5. Rotate-WireGuardPSK.ps1 DryRun & Test-PQConnection.ps1 OfflineAudit Check ==="
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pq-vpn-test-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding $false

try {
    $privK = (& $newKeyScript -Format Base64).Trim()
    $pubK = (& $newKeyScript -Format Base64).Trim()
    $oldPsk = (& $newKeyScript -Format Base64).Trim()

    $wgGood = Join-Path $tempDir 'good-wg.conf'
    $wgContent = @"
[Interface]
PrivateKey = $privK
Address = 10.66.66.2/32
DNS = 9.9.9.9, 1.1.1.1

[Peer]
PublicKey = $pubK
PresharedKey = $oldPsk
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"@
    [System.IO.File]::WriteAllText($wgGood, $wgContent, $utf8NoBom)

    $rotateScript = Join-Path $windowsDir 'Rotate-WireGuardPSK.ps1'
    & $rotateScript -DryRun -LocalConfigPath $wgGood | Out-Null
    $rotatedBytes = [System.IO.File]::ReadAllBytes($wgGood)
    $rotatedHasBom = ($rotatedBytes.Length -ge 3 -and $rotatedBytes[0] -eq 0xEF -and $rotatedBytes[1] -eq 0xBB -and $rotatedBytes[2] -eq 0xBF)
    $rotatedText = [System.Text.Encoding]::UTF8.GetString($rotatedBytes)
    $newPskMatch = [regex]::Match($rotatedText, '(?m)^PresharedKey\s*=\s*([A-Za-z0-9+/]{43}=)\s*$')

    Assert-True (-not $rotatedHasBom) "Rotate-WireGuardPSK.ps1 preserves UTF-8 without BOM"
    Assert-True ($newPskMatch.Success -and $newPskMatch.Groups[1].Value -ne $oldPsk) "Rotate-WireGuardPSK.ps1 replaces PresharedKey with a new key"
    Assert-True (($rotatedText -match [regex]::Escape($privK)) -and ($rotatedText -match 'Endpoint = 203\.0\.113\.10:51820')) "Rotate-WireGuardPSK.ps1 preserves existing sections/fields"
    Assert-True (Test-Path (Join-Path $tempDir 'rotation.log')) "Rotate-WireGuardPSK.ps1 writes rotation.log"

    $ovpnGood = Join-Path $tempDir 'good-pq.ovpn'
    $ovpnContent = @"
client
dev tun
proto udp
remote 203.0.113.10 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.3
tls-groups X25519MLKEM768:SecP384r1MLKEM1024
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA512
allow-compression no
reneg-sec 1800
block-outside-dns
verb 4
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
00000000000000000000000000000000
-----END OpenVPN Static key V1-----
</tls-crypt>
"@
    [System.IO.File]::WriteAllText($ovpnGood, $ovpnContent, $utf8NoBom)

    $testScript = Join-Path $windowsDir 'Test-PQConnection.ps1'

    & powershell -NoProfile -ExecutionPolicy Bypass -File $testScript -OfflineAudit -WireGuardConfigPath $wgGood -OpenVPNConfigPath $ovpnGood | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "Test-PQConnection.ps1 PASSES on hardened WireGuard + OpenVPN profiles"

    # Negative test 1: WireGuard missing PresharedKey
    $wgBad = Join-Path $tempDir 'bad-wg.conf'
    $wgBadContent = $wgContent -replace '(?m)^PresharedKey\s*=.*\r?\n', ''
    [System.IO.File]::WriteAllText($wgBad, $wgBadContent, $utf8NoBom)
    & powershell -NoProfile -ExecutionPolicy Bypass -File $testScript -OfflineAudit -WireGuardConfigPath $wgBad | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) "Test-PQConnection.ps1 FAILS on WireGuard profile missing PresharedKey"

    # Negative test 2: OpenVPN downgraded to classical X25519
    $ovpnBad = Join-Path $tempDir 'bad-classical.ovpn'
    $ovpnBadContent = $ovpnContent -replace 'X25519MLKEM768:SecP384r1MLKEM1024', 'X25519'
    [System.IO.File]::WriteAllText($ovpnBad, $ovpnBadContent, $utf8NoBom)
    & powershell -NoProfile -ExecutionPolicy Bypass -File $testScript -OfflineAudit -OpenVPNConfigPath $ovpnBad | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) "Test-PQConnection.ps1 FAILS on downgraded classical-only OpenVPN profile"
}
finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "=== Verification Summary: $passed passed, $failed failed ==="
if ($failed -gt 0) {
    exit 1
}
exit 0
