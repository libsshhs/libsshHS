# Fresh powershell.exe or pwsh.exe process. Only public, synthetic fixture data.
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$session = Join-Path $root 'output\login\windows-session-12-2.txt'
$test = Join-Path $root 'output\fido2\client\Test-HotStoneFido2.ps1'
$bytes = [IO.File]::ReadAllBytes($session)
$sha = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
finally { $sha.Dispose() }
if ($digest -cne '301BFFB1E29BC99849A7CDC681DFAF2DD1303427DA75B050335D801860F91954') {
    throw 'Unexpected setup module.'
}
function Assert-Stopped([string]$Expected) {
    try { & $test } catch {
        if ($_.Exception.Message.Contains($Expected)) { return }
        throw
    }
    throw "Expected a stop at $Expected"
}
function Read-Host { 'N' }
Assert-Stopped 'same PowerShell'
$m = New-Module -Name HotStone -ScriptBlock ([scriptblock]::Create([Text.Encoding]::ASCII.GetString($bytes)))
Import-Module -Global -ModuleInfo $m -Force
Assert-Stopped 'first run'
& $m {
    param($File)
    $prefix = [byte[]]@(0,0,0,26) + [Text.Encoding]::ASCII.GetBytes('sk-ssh-ed25519@openssh.com')
    $suffix = [byte[]]@(0,0,0,12) + [Text.Encoding]::ASCII.GetBytes('ssh:hotstone')
    $raw = [byte[]]@(0,0,0,32) + [byte[]]::new(32)
    $key = [Convert]::ToBase64String($prefix + $raw + $suffix)
    $script:Identity = Read-PublicLine "sk-ssh-ed25519@openssh.com $key" -Fido2
    $script:Identity.Path = $File
    $script:Identity.HasPublic = $false
    $script:Identity.Digest = Get-KeyDigest $File
    $public = [byte[]]@(0,0,0,11) + [Text.Encoding]::ASCII.GetBytes('ssh-ed25519') + $raw
    $script:Endpoint = Read-Verification ("LOGIN " + $script:Identity.Fingerprint + [char]10 +
                                         "HOST " + [Convert]::ToBase64String($public))
    $script:Endpoint.Tested = $false
    $script:Endpoint.Server = 'fixture.invalid'
    $script:Endpoint.Port = 2223
    $script:Endpoint.User = 'fixture'
} $session
Assert-Stopped 'Finish the verified login'
& $m { $script:Endpoint.Tested = $true }
& $test -Shell
function Read-Host { 'Y' }
# The module file deliberately cannot unlock. No network or PIN prompt.
try {
    $result = (& $test 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 1) { throw 'Expected an invalid file exit code.' }
} catch {
    # Windows PowerShell wraps redirected native stderr in a terminating error.
    if ($_.FullyQualifiedErrorId -notlike 'NativeCommandError*') { throw }
    $result = $_.Exception.Message
}
if ($result -notmatch 'Expected an OpenSSH security key file') {
    throw "CLI argument failure: $result"
}
& $m { $script:Endpoint.Login = 'wrong' }
Assert-Stopped 'Select the FIDO2 key'
& $m { $script:Identity.Digest = 'wrong' }
Assert-Stopped 'login key changed'
Write-Host "PASS launcher ($($PSVersionTable.PSVersion))"
