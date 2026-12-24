# Reuse only the verified endpoint and identity from this setup session.
[CmdletBinding()]
param([switch]$Shell)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$modules = @(Get-Module -Name HotStone)
if ($modules.Count -ne 1) {
    throw 'Use the same PowerShell window B after the verified login in Step 7.'
}
$settings = & $modules[0] {
    Assert-Identity
    $target = $script:Endpoint
    if (-not $target -or -not $target.Tested) {
        throw 'Finish the verified login in Step 7. After exit, wait for [OK] in B.'
    }
    if (-not $script:Identity.Public.StartsWith('sk-ssh-ed25519@openssh.com ') -or
        $target.Login -cne $script:Identity.Fingerprint -or
        -not $target.Public.StartsWith('ssh-ed25519 ')) {
        throw 'Select the FIDO2 key from Step 4 and verify the host in Step 7.'
    }
    Assert-Server $target.Server
    return @{
        Server = $target.Server
        Port = $target.Port
        User = $target.User
        HostBlob = $target.Public.Split(' ')[1]
        HostPin = $target.Fingerprint
        LoginPin = $target.Login
        File = $script:Identity.Path
    }
}
Write-Host "1. [B | PC] libsshHS will connect to $($settings.User)@$($settings.Server) on port $($settings.Port)."
Write-Host "   Host key  $($settings.HostPin)"
Write-Host "   Login key $($settings.LoginPin)"
if ($Shell) {
    Write-Host '   After login, use the Linux shell in B. Type exit and press Enter to return.'
} else {
    Write-Host '   The client will run id -un and return to PowerShell automatically.'
}
Write-Host ''
if ((Read-Host '[B | PC] Compare with A. If all values match, type Y and press Enter') -notmatch '\A[yY]\z') {
    Write-Host '[STOP] No connection made.'
    return
}
$options = @('--server', $settings.Server, '--port', [string]$settings.Port, '--user', $settings.User,
             '--host-blob', $settings.HostBlob, '--host-pin', $settings.HostPin,
             '--login-pin', $settings.LoginPin, '--identity', $settings.File)
if ($Shell) { $options += '--shell' }
& (Join-Path $PSScriptRoot 'runtime\python.exe') -I -B (Join-Path $PSScriptRoot 'hotstone_fido2.py') @options
if ($LASTEXITCODE -ne 0) {
    Write-Host "[B | PC] Client ended with status $LASTEXITCODE. Keep Window A open."
}
