# Sign the Debian test feed with a project-specific WSL key and a Windows DPAPI secret.
[CmdletBinding()]
param([string]$Distribution = 'Ubuntu-24.04', [ValidateRange(1, 365)][int]$ValidDays = 30)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$vault = Join-Path $env:LOCALAPPDATA 'libsshHS\apt-signing'
$secretFile = Join-Path $vault 'unlock.dpapi'
$pinFile = Join-Path $vault 'fingerprint.txt'
$uid = 'libsshHS Debian Test Packages <info@libsshhs.org>'
# Windows PowerShell pipes to native programs with the console input encoding. A UTF-8
# encoding with preamble would put a BOM in front of the passphrase.
$consoleEncoding = [Console]::InputEncoding
Push-Location $root
try {
    [Console]::InputEncoding = New-Object Text.UTF8Encoding $false
    $linuxHome = (& wsl.exe -d $Distribution --exec printenv HOME).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $linuxHome.StartsWith('/')) { throw 'WSL home unavailable' }
    $keyDir = "$linuxHome/.local/share/libsshhs/apt-signing"
    & wsl.exe -d $Distribution --exec install -d -m 0700 $keyDir
    if ($LASTEXITCODE -ne 0) { throw 'Unable to open the WSL signing directory' }
    $gpg = @('-d', $Distribution, '--exec', 'gpg', '--homedir', $keyDir, '--batch')
    $list = @(& wsl.exe @gpg --with-colons --list-secret-keys)
    if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect the signing keyring' }
    $ids = @($list | Where-Object { $_ -like 'fpr:*' } | ForEach-Object { $_.Split(':')[9] })
    if ($ids.Count -gt 1) { throw 'Multiple keys in the project signing directory' }
    if ($ids.Count -eq 0 -and (Test-Path -LiteralPath $pinFile)) {
        throw 'Restore the pinned private key before signing'
    }
    if (-not (Test-Path -LiteralPath $secretFile)) {
        if ($ids.Count -or (Test-Path -LiteralPath $pinFile)) { throw 'Restore the signing credential before continuing' }
        [void][IO.Directory]::CreateDirectory($vault)
        $bytes = New-Object byte[] 48
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $secure = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
        [Array]::Clear($bytes, 0, $bytes.Length)
        $sealed = ConvertFrom-SecureString $secure
        $stream = [IO.File]::Open($secretFile, 'CreateNew', 'Write', 'None')
        try {
            $data = [Text.Encoding]::ASCII.GetBytes($sealed)
            $stream.Write($data, 0, $data.Length)
        } finally { $stream.Dispose() }
    }
    $secure = ConvertTo-SecureString ([IO.File]::ReadAllText($secretFile))
    $credential = New-Object Management.Automation.PSCredential('apt-signing', $secure)
    $unlock = $credential.GetNetworkCredential().Password
    if ($ids.Count -eq 0) {
        # GnuPG on Linux expects LF on passphrase-fd. Normalize the Windows pipe.
        $unlock | & wsl.exe -d $Distribution --exec python3 -c "import subprocess,sys; p=sys.stdin.buffer.readline().rstrip(b'\r\n')+b'\n'; subprocess.run(['gpg','--homedir',sys.argv[1],'--batch','--pinentry-mode','loopback','--passphrase-fd','0','--quick-generate-key',sys.argv[2],'ed25519','sign','2y'],input=p,check=True)" $keyDir $uid
        if ($LASTEXITCODE -ne 0) { throw 'Signing key generation failed' }
        $list = @(& wsl.exe @gpg --with-colons --list-secret-keys)
        $ids = @($list | Where-Object { $_ -like 'fpr:*' } | ForEach-Object { $_.Split(':')[9] })
    }
    if ($ids.Count -ne 1 -or $ids[0] -notmatch '^[0-9A-F]{40,64}$') { throw 'Expected one project signing key' }
    $fingerprint = $ids[0]
    if (Test-Path -LiteralPath $pinFile) {
        if ([IO.File]::ReadAllText($pinFile).Trim() -ne $fingerprint) { throw 'Signing fingerprint has changed' }
    } else {
        [IO.File]::WriteAllText($pinFile, $fingerprint)
    }
    $unlock | & wsl.exe -d $Distribution --exec env "GNUPGHOME=$keyDir" python3 -B werkzeuge/apt_quelle.py --signer $fingerprint --passphrase-stdin --valid-days $ValidDays
    if ($LASTEXITCODE -ne 0) { throw 'Repository generation failed' }
    Write-Output "OpenPGP fingerprint $fingerprint"
} finally {
    Remove-Variable unlock, credential -ErrorAction SilentlyContinue
    [Console]::InputEncoding = $consoleEncoding
    Pop-Location
}
