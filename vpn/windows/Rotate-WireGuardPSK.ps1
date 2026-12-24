[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$LocalConfigPath,
    [string]$TunnelName,
    [switch]$RestartTunnel,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$newKeyScript = Join-Path $scriptRoot 'New-PQKey.ps1'

if (-not $LocalConfigPath) {
    if (-not $ConfigPath) {
        $ConfigPath = Join-Path $repoRoot 'config.json'
    }
    if (-not (Test-Path $ConfigPath)) {
        throw "Config file not found: $ConfigPath"
    }
    $cfg = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $profilesDir = Join-Path $repoRoot 'profiles'
    $LocalConfigPath = Join-Path $profilesDir "$($cfg.clientName)-wg.conf"
    if (-not $TunnelName) {
        $TunnelName = "$($cfg.clientName)-wg"
    }
}
else {
    $cfg = $null
    if ($ConfigPath -and (Test-Path $ConfigPath)) {
        $cfg = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    }
}

if (-not (Test-Path $LocalConfigPath)) {
    throw "WireGuard client config not found: $LocalConfigPath"
}

$content = [System.IO.File]::ReadAllText($LocalConfigPath, [System.Text.Encoding]::UTF8)
$lines = $content -split "`r?`n"

$privKey = $null
$inInterface = $false
foreach ($line in $lines) {
    $trim = $line.Trim()
    if ($trim -match '^\[Interface\]$') { $inInterface = $true; continue }
    if ($trim -match '^\[Peer\]$') { $inInterface = $false; continue }
    if ($inInterface -and $trim -match '^PrivateKey\s*=\s*(.+)$') {
        $privKey = $Matches[1].Trim()
        break
    }
}

$newPsk = (& $newKeyScript -Format Base64).Trim()
if ($newPsk -notmatch '^[A-Za-z0-9+/]{43}=$') {
    throw "Generated PSK failed format check."
}

if (-not $DryRun) {
    if (-not $cfg) {
        throw "config.json is required for live VPS PSK rotation."
    }
    if (-not $privKey) {
        throw "Could not extract client PrivateKey from $LocalConfigPath to derive peer PublicKey."
    }
    $wgExe = "$env:ProgramFiles\WireGuard\wg.exe"
    if (-not (Test-Path $wgExe)) {
        $wgCmd = Get-Command wg -ErrorAction SilentlyContinue
        if ($wgCmd) { $wgExe = $wgCmd.Source } else { throw "wg.exe not found. Install WireGuard for Windows first." }
    }
    $peerPub = ($privKey | & $wgExe pubkey).Trim()
    if ($peerPub -notmatch '^[A-Za-z0-9+/]{43}=$') {
        throw "Failed to derive client WireGuard PublicKey."
    }

    $vpsPort = 22
    if ($cfg.vpsPort) { $vpsPort = [int]$cfg.vpsPort }
    $remoteTarget = "$($cfg.vpsUser)@$($cfg.vpsHost)"
    $sshArgs = @('-p', "$vpsPort", '-o', 'StrictHostKeyChecking=accept-new')
    if ($cfg.sshKeyPath) {
        $sshKeyExpanded = $cfg.sshKeyPath -replace '^~', $env:USERPROFILE
        $sshArgs += @('-i', $sshKeyExpanded)
    }

    $sudoPrefix = ''
    if ($cfg.vpsUser -ne 'root') { $sudoPrefix = 'sudo ' }
    $remoteCmd = "${sudoPrefix}/usr/local/sbin/pq-wg-rotate-psk '$peerPub'"

    Write-Host "Rotating PSK on VPS ($remoteTarget) via stdin..."
    $newPsk | & ssh @sshArgs $remoteTarget $remoteCmd
    if ($LASTEXITCODE -ne 0) {
        throw "Remote PSK rotation failed with exit code $LASTEXITCODE. Local config was NOT modified."
    }
}
else {
    Write-Host "[DRY-RUN] Skipping SSH/VPS call; updating local config only: $LocalConfigPath"
}

$newLines = New-Object System.Collections.Generic.List[string]
$inPeer = $false
$replaced = $false
foreach ($line in $lines) {
    $trim = $line.Trim()
    if ($trim -match '^\[Peer\]$') {
        $inPeer = $true
        $newLines.Add($line)
        continue
    }
    if ($trim -match '^\[Interface\]$') {
        if ($inPeer -and -not $replaced) {
            $newLines.Add("PresharedKey = $newPsk")
            $replaced = $true
        }
        $inPeer = $false
        $newLines.Add($line)
        continue
    }
    if ($inPeer -and $trim -match '^PresharedKey\s*=') {
        $newLines.Add("PresharedKey = $newPsk")
        $replaced = $true
        continue
    }
    $newLines.Add($line)
}
if ($inPeer -and -not $replaced) {
    $newLines.Add("PresharedKey = $newPsk")
    $replaced = $true
}
if (-not $replaced) {
    throw "No [Peer] section found in $LocalConfigPath to update PresharedKey."
}

$updatedText = ($newLines -join "`r`n")
if (-not $updatedText.EndsWith("`r`n")) {
    $updatedText += "`r`n"
}
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($LocalConfigPath, $updatedText, $utf8NoBom)

$logDir = Split-Path -Parent $LocalConfigPath
$logFile = Join-Path $logDir 'rotation.log'
$ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$modeLabel = 'LIVE'
if ($DryRun) { $modeLabel = 'DRY-RUN' }
$logEntry = "$ts [$modeLabel] Rotated WireGuard PresharedKey for $(Split-Path -Leaf $LocalConfigPath)`r`n"
[System.IO.File]::AppendAllText($logFile, $logEntry, $utf8NoBom)

if ($RestartTunnel -and -not $DryRun -and $TunnelName) {
    $svcName = "WireGuardTunnel`$$TunnelName"
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host "Restarting Windows service $svcName..."
        Restart-Service -Name $svcName -Force
    }
    else {
        Write-Warning "Service $svcName not found. Re-import or toggle the tunnel in WireGuard GUI to apply the new PSK."
    }
}

Write-Host "[OK] WireGuard PSK rotation completed ($modeLabel). Timestamp logged to $logFile."
