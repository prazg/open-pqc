[CmdletBinding()]
param(
    [ValidateSet('Base64', 'Hex')]
    [string]$Format = 'Base64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($bytes)
}
finally {
    if ($null -ne $rng) {
        $rng.Dispose()
    }
}

if ($Format -eq 'Hex') {
    $hex = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
    Write-Output $hex
}
else {
    $b64 = [System.Convert]::ToBase64String($bytes)
    Write-Output $b64
}
