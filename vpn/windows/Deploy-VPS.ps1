[CmdletBinding()]
param(
    [string]$ConfigPath,
    [ValidateSet('Both', 'WireGuard', 'OpenVPN')]
    [string]$Stack = 'Both',
    [switch]$WithRosenpass,
    [switch]$AllowClassicalFallback,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
if (-not $ConfigPath) {
    $ConfigPath = Join-Path $repoRoot 'config.json'
}
if (-not (Test-Path $ConfigPath)) {
    throw "Config file not found: $ConfigPath. Copy config.example.json to config.json and fill in your VPS details."
}

$cfg = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json

if (-not $cfg.vpsHost -or $cfg.vpsHost -eq 'YOUR_VPS_IP_OR_HOSTNAME') {
    throw "Please set 'vpsHost' in $ConfigPath before deploying."
}
if (-not $cfg.vpsUser) { throw "Missing 'vpsUser' in $ConfigPath." }
if (-not $cfg.clientName) { throw "Missing 'clientName' in $ConfigPath." }
if ($cfg.clientName -notmatch '^[a-zA-Z0-9._-]+$') {
    throw "clientName '$($cfg.clientName)' contains invalid characters. Use only letters, digits, '.', '_', '-'."
}

$vpsPort = 22
if ($cfg.vpsPort) { $vpsPort = [int]$cfg.vpsPort }

$sshKeyExpanded = $null
if ($cfg.sshKeyPath) {
    $sshKeyExpanded = $cfg.sshKeyPath -replace '^~', $env:USERPROFILE
    if (-not (Test-Path $sshKeyExpanded) -and -not $DryRun) {
        throw "SSH key not found at: $sshKeyExpanded"
    }
}

$serverDir = Join-Path $repoRoot 'server'
$shFiles = Get-ChildItem -Path $serverDir -Filter '*.sh'
if ($shFiles.Count -eq 0) {
    throw "No .sh scripts found under $serverDir"
}

foreach ($f in $shFiles) {
    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        throw "Script $($f.Name) has a UTF-8 BOM. Linux bash scripts must be UTF-8 without BOM."
    }
    if ($bytes -contains 13) {
        throw "Script $($f.Name) contains CR (CRLF) line endings. Linux bash scripts must use LF only."
    }
}

$sshCmd = Get-Command ssh -ErrorAction SilentlyContinue
$scpCmd = Get-Command scp -ErrorAction SilentlyContinue
if ((-not $sshCmd -or -not $scpCmd) -and -not $DryRun) {
    throw "OpenSSH client (ssh/scp) not found. Install Windows OpenSSH Client optional feature."
}

$remoteTarget = "$($cfg.vpsUser)@$($cfg.vpsHost)"
$sshCommonArgs = @('-p', "$vpsPort", '-o', 'StrictHostKeyChecking=accept-new')
$scpCommonArgs = @('-P', "$vpsPort", '-o', 'StrictHostKeyChecking=accept-new')
if ($sshKeyExpanded) {
    $sshCommonArgs += @('-i', $sshKeyExpanded)
    $scpCommonArgs += @('-i', $sshKeyExpanded)
}

$dnsJoined = ($cfg.dnsServers -join ', ')
$sudoPrefix = ''
if ($cfg.vpsUser -ne 'root') {
    $sudoPrefix = 'sudo '
}

$setupFlags = @()
if ($Stack -eq 'WireGuard') { $setupFlags += '--skip-openvpn' }
if ($Stack -eq 'OpenVPN') { $setupFlags += '--skip-wireguard' }
if ($WithRosenpass -or ($cfg.enableRosenpass -eq $true)) { $setupFlags += '--with-rosenpass' }
if ($AllowClassicalFallback) { $setupFlags += '--allow-classical-fallback' }
$flagStr = $setupFlags -join ' '

$remoteEnvParts = @(
    "CLIENT_NAME='$($cfg.clientName)'",
    "DNS_SERVERS='$dnsJoined'",
    "WG_PORT='$($cfg.wireguard.port)'",
    "WG_SUBNET='$($cfg.wireguard.subnet)'",
    "WG_SERVER_IP='$($cfg.wireguard.serverIp)'",
    "WG_CLIENT_IP='$($cfg.wireguard.clientIp)'",
    "OVPN_PORT='$($cfg.openvpn.port)'",
    "OVPN_PROTO='$($cfg.openvpn.protocol)'",
    "OVPN_SUBNET='$($cfg.openvpn.subnet)'",
    "OVPN_NETMASK='$($cfg.openvpn.netmask)'",
    "OVPN_TLS_GROUPS='$($cfg.openvpn.tlsGroups)'",
    "OVPN_RENEG_SEC='$($cfg.openvpn.renegSec)'",
    "ROSENPASS_PORT='$($cfg.rosenpassPort)'"
)
$remoteEnv = $remoteEnvParts -join ' '

$remoteSetupCmd = "mkdir -p ~/pq-vpn-setup && chmod 700 ~/pq-vpn-setup"
$remoteRunCmd = "cd ~/pq-vpn-setup && chmod +x *.sh && ${sudoPrefix}${remoteEnv} bash ./setup-all.sh $flagStr"

if ($DryRun) {
    Write-Host "[DRY-RUN] Verified LF + no-BOM on $($shFiles.Count) server scripts."
    Write-Host "[DRY-RUN] Would run ssh $remoteTarget : $remoteSetupCmd"
    Write-Host "[DRY-RUN] Would scp server/*.sh -> ${remoteTarget}:~/pq-vpn-setup/"
    Write-Host "[DRY-RUN] Would run ssh $remoteTarget : $remoteRunCmd"
    exit 0
}

Write-Host "Preparing remote staging directory on $remoteTarget..."
& ssh @sshCommonArgs $remoteTarget $remoteSetupCmd
if ($LASTEXITCODE -ne 0) { throw "Failed to create remote staging directory." }

Write-Host "Uploading server scripts..."
$localPaths = $shFiles | ForEach-Object { $_.FullName }
& scp @scpCommonArgs @localPaths "${remoteTarget}:~/pq-vpn-setup/"
if ($LASTEXITCODE -ne 0) { throw "scp upload failed." }

Write-Host "Running post-quantum VPN setup on VPS..."
& ssh -t @sshCommonArgs $remoteTarget $remoteRunCmd
if ($LASTEXITCODE -ne 0) { throw "Remote setup-all.sh failed with exit code $LASTEXITCODE." }

$profilesDir = Join-Path $repoRoot 'profiles'
New-Item -ItemType Directory -Force -Path $profilesDir | Out-Null

$filesToFetch = @()
if ($Stack -ne 'OpenVPN') {
    $filesToFetch += "$($cfg.clientName)-wg.conf"
}
if ($Stack -ne 'WireGuard') {
    $filesToFetch += "$($cfg.clientName)-pq.ovpn"
}
if ($WithRosenpass -or ($cfg.enableRosenpass -eq $true)) {
    $filesToFetch += "$($cfg.clientName)-rosenpass-linux-wsl2.tar.gz"
}

foreach ($fileName in $filesToFetch) {
    $remoteSrc = "/root/pq-vpn-clients/$fileName"
    if ($cfg.vpsUser -ne 'root') {
        $copyCmd = "sudo cp '$remoteSrc' ~/pq-vpn-setup/$fileName && sudo chown $($cfg.vpsUser):$($cfg.vpsUser) ~/pq-vpn-setup/$fileName && chmod 600 ~/pq-vpn-setup/$fileName"
        & ssh -t @sshCommonArgs $remoteTarget $copyCmd
        $remoteSrc = "~/pq-vpn-setup/$fileName"
    }
    $localDest = Join-Path $profilesDir $fileName
    Write-Host "Downloading $fileName to $localDest..."
    & scp @scpCommonArgs "${remoteTarget}:${remoteSrc}" $localDest
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $fileName" }

    # Lock down ACL to current user only
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls $localDest /inheritance:r /grant:r "${currentUser}:(R,W)" | Out-Null
}

Write-Host ""
Write-Host "=== Deployment Complete ===" -ForegroundColor Green
Write-Host "Profiles saved in: $profilesDir"
Write-Host "Next step: run .\windows\Test-PQConnection.ps1 -OfflineAudit to verify profile hardening."
