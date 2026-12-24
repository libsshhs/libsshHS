# Run in a new interactive PowerShell window. All paths and keys are disposable.
# Only this script's in-memory clipboard is used. No system profiles are changed.
[CmdletBinding()]
param([switch]$Loopback, [switch]$InteractiveKey, [switch]$Online)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
if ($InteractiveKey -and -not $Loopback) { throw 'Use -InteractiveKey with -Loopback.' }
if (Get-Module HotStone) { throw 'Use a fresh PowerShell window.' }
$src = Split-Path -Parent $PSScriptRoot
$systemTool = Join-Path ([Environment]::SystemDirectory) 'OpenSSH\ssh-keygen.exe'
$counter = 0

function Assert-Case([string]$Id, [bool]$Passed) {
    if (-not $Passed) { throw "FAILED $Id" }
    $script:counter++
    Write-Host "PASS $Id"
}
function Assert-Refused([string]$Id, [scriptblock]$Action, [string]$Reason) {
    $caught = $false
    try { & $Action | Out-Null }
    catch {
        if ($_.Exception.Message -notmatch $Reason) { throw }
        $caught = $true
    }
    Assert-Case $Id $caught
}
function Read-FixtureLine($Process) {
    $pending = $Process.StandardOutput.ReadLineAsync()
    if (-not $pending.Wait(20000)) { throw 'Loopback fixture did not respond.' }
    if ($null -eq $pending.Result) { throw ('Loopback fixture ended early. ' + $Process.StandardError.ReadToEnd()) }
    return $pending.Result
}
function New-TestIdentity([string]$Folder) {
    # Only for testing the existing-key path without interactive input.
    $process = [Diagnostics.Process]::new()
    try {
        $process.StartInfo.FileName = $systemTool
        $process.StartInfo.WorkingDirectory = $Folder
        $process.StartInfo.Arguments = '-q -t ed25519 -N "" -f key'
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        if (-not $process.Start() -or -not $process.WaitForExit(15000) -or $process.ExitCode) {
            throw 'Fixture key generation failed.'
        }
    } finally { $process.Dispose() }
}

# Build both strings from the same sources as the installer.
Push-Location -LiteralPath (Join-Path $src 'src\hotstone-login')
try {
    $text = (python.exe -B -c 'import setup_windows as w;print(w.session_source())') -join [char]10
    $verifier = (python.exe -B -c 'import setup_windows as w;print(w.verifier())') -join [char]10
    $offline = (python.exe -B -c 'import setup_windows as w;print(w.verifier(offline=True))') -join [char]10
    if ($LASTEXITCODE -ne 0 -or -not $offline -or -not $text -or -not $verifier) { throw 'Generator failed.' }
} finally { Pop-Location }
$onlineBlock = [scriptblock]::Create($verifier)
$localBlock = [scriptblock]::Create($offline)
$choice = 'LOAD'
$localSource = [IO.Path]::GetTempFileName()
function Read-Host {
    param($Prompt)
    if ($Prompt -like '*Full path*') { $script:pathPrompts++; return $localSource }
    if ($Prompt -notlike '*Text verified*') { throw 'Unexpected question' }
    $script:verified++
    return $choice
}
function Get-Clipboard { throw 'The verification block must never read the clipboard.' }
$verified = 0
$pathPrompts = 0
try {
    [IO.File]::WriteAllText($localSource, $text + [char]10 + 'throw "unexpected execution"', [Text.Encoding]::ASCII)
    & $localBlock
    Assert-Case 'W01 modified text stopped before consent' ($verified -eq 0 -and $null -eq (Get-Module HotStone))
    [IO.File]::WriteAllText($localSource, $text, [Text.Encoding]::ASCII)
    $choice = ''
    & $localBlock
    Assert-Case 'W02 empty consent' ($verified -eq 1 -and $null -eq (Get-Module HotStone))
    $choice = 'LOAD'
    if ($Online) {
        $beforePaths = $pathPrompts
        $expected = [regex]::Match($verifier, '[0-9A-F]{64}').Value
        if (-not $expected) { throw 'Missing SHA-256 pin' }
        $wrongPin = [scriptblock]::Create($verifier.Replace($expected, ('0' * 64)))
        & $wrongPin
        Assert-Case 'WD1 online wrong pin stops before consent' ($verified -eq 1 -and $null -eq (Get-Module HotStone))
        $choice = ''
        & $onlineBlock
        Assert-Case 'WD2 online Enter cancels after verification' ($verified -eq 2 -and $null -eq (Get-Module HotStone))
        $choice = 'LOAD'
        & $onlineBlock
        Assert-Case 'WD3 online needs no path' ($beforePaths -eq $pathPrompts)
    } else { & $localBlock }
    $module = Get-Module HotStone
    Assert-Case 'W03 pin and explicit LOAD' ($verified -eq (2 + [int]$Online.IsPresent) -and $module.ExportedCommands.Count -eq 5)
} finally { [IO.File]::Delete($localSource) }
$work = & $module { New-PrivateFolder ([IO.Path]::GetTempPath()) }
$folder = Join-Path $work 'Key test [1]'
$target = Join-Path $folder 'hotstone-server'
$alternate = Join-Path $folder 'key'
$fixture = $null
$started = $false
try {
    & $module {
        param($Directory, $Manual)
        $script:KeyDirectory = $Directory
        $script:TestSecret = [Guid]::NewGuid().ToString('N') + [char]220 + '#'
        $script:Answers = [Collections.Queue]::new()
        $script:Clip = ''
        $script:ClipFailure = $false
        $script:Messages = [Collections.Generic.List[string]]::new()
        function script:Write-Host {
            param([string]$Message, [switch]$NoNewline, [string]$ForegroundColor)
            $script:Messages.Add($Message)
            Microsoft.PowerShell.Utility\Write-Host $Message -NoNewline:$NoNewline
        }
        $script:Interactive = $Manual
        function script:Read-Host {
            param($Prompt, [switch]$AsSecureString)
            if ($AsSecureString) {
                if ($script:Interactive) {
                    return Microsoft.PowerShell.Utility\Read-Host -Prompt $Prompt -AsSecureString
                }
                return ConvertTo-SecureString $script:TestSecret -AsPlainText -Force
            }
            if ($script:Answers.Count -eq 0) { throw "Unexpected prompt $Prompt" }
            return $script:Answers.Dequeue()
        }
        function script:Set-Clipboard {
            param([string]$Value)
            if ($script:ClipFailure) { throw 'Clipboard busy.' }
            $script:Clip = $Value
        }
        function script:Get-Clipboard { return $script:Clip }
        Initialize-KeyConsole
    } $folder $InteractiveKey.IsPresent
    $s1 = ConvertTo-SecureString ('a' * 12) -AsPlainText -Force
    $s2 = ConvertTo-SecureString ('b' * 12) -AsPlainText -Force
    try {
        Assert-Case 'W04 passphrase mismatch' (-not [HotStoneSetup.KeyConsole]::Match($s1, $s2))
        foreach ($size in 11,12,128,129) {
            $tmp = ConvertTo-SecureString ('a' * $size) -AsPlainText -Force
            try {
                Assert-Case "W05 length $size" ([HotStoneSetup.KeyConsole]::Match($tmp,$tmp) -eq ($size -in 12,128))
            } finally { $tmp.Dispose() }
        }
    } finally { $s1.Dispose(); $s2.Dispose() }
    New-HotStoneKey
    $line = & $module { $script:Clip }
    $pin = Get-HotStoneKeyFingerprint
    $check = & $systemTool -l -E sha256 -f "$target.pub"
    Assert-Case 'W06 correct fingerprint and clipboard content' (
        $LASTEXITCODE -eq 0 -and ($check -split '\s+')[1] -ceq $pin -and
        $line -cmatch '\Assh-ed25519 [A-Za-z0-9+/]{68}\z' -and [IO.File]::ReadAllText("$target.pub").StartsWith($line))
    Assert-Case 'W07 no staging leftovers' (@(Get-ChildItem -LiteralPath $folder -Force).Count -eq 2)
    & $module { $script:ClipFailure = $true; $script:Messages.Clear() }
    Copy-HotStonePublicKey
    $message = & $module { $script:Messages -join [char]10 }
    Assert-Case 'W08 honest clipboard failure' ($message.Contains('Clipboard unavailable') -and -not $message.Contains('copied to clipboard'))
    Assert-Case 'W45 no specific SSH client or mouse gesture in setup output' (
        ($text + $offline + $verifier + $message) -notmatch 'PuTTY|right.click|release the mouse|title bar')
    Assert-Case 'W46 clipboard fallback identifies the server setup field' (
        $message.Contains('in B and use Copy') -and $message.Contains('[A | Setup]') -and
        $message.Contains('use Paste once and press Enter'))
    $old = (Get-FileHash -LiteralPath $target).Hash
    & $module { $script:ClipFailure = $false; $script:Answers.Enqueue('') }
    New-HotStoneKey
    Assert-Case 'W09 no overwrite' ($old -ceq (Get-FileHash -LiteralPath $target).Hash)
    Assert-Refused 'W10 no .pub as private key' { Use-HotStoneKey -Path "$target.pub" } 'private key path'
    $skLine = 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAADHNzaDpob3RzdG9uZQ=='
    $skPin = 'SHA256:M3k+y+YoCZHoKivvHxpA6JZ036f7xrGxNHMk0ctDwOU'
    $parsed = & $module { param($Line) Read-PublicLine $Line -Fido2 } ($skLine + ' pc')
    Assert-Case 'WF01 canonical FIDO2 public line and fingerprint' ($parsed.Public -ceq $skLine -and $parsed.Fingerprint -ceq $skPin)
    Assert-Refused 'WF02 FIDO2 cannot serve as a host or regular key' {
        & $module { param($Line) Read-PublicLine $Line } $skLine
    } 'single Ed25519'
    Assert-Refused 'WF03 FIDO2 rejects regular Ed25519' {
        & $module { param($Line) Read-PublicLine $Line -Fido2 } $line
    } 'Ed25519-SK'
    Assert-Refused 'WF04 reject a different relying party' {
        & $module { Read-PublicLine 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAADHNzaDpob3RzdG9ueA==' -Fido2 }
    } 'ssh:hotstone'
    Assert-Case 'WF05 FIDO2 enrollment and restricted login policy' (
        $text.Contains('-t ed25519-sk -w internal -O verify-required -O application=ssh:hotstone') -and
        $text.Contains('PubkeyAcceptedAlgorithms=sk-ssh-ed25519@openssh.com') -and $text.Contains('SecurityKeyProvider=internal'))
    $skTarget = Join-Path $folder 'hotstone-fido2'
    [IO.File]::WriteAllText($skTarget, 'existing file')
    & $module { $script:Answers.Enqueue('') }
    New-HotStoneKey -Fido2
    Assert-Case 'WF06 FIDO2 never overwrites an existing handle' ([IO.File]::ReadAllText($skTarget) -ceq 'existing file')
    [IO.File]::Delete($skTarget)
    New-TestIdentity $folder
    Assert-Refused 'WF07 existing software key rejected by FIDO2 selector' {
        Use-HotStoneKey -Fido2 -Path $alternate
    } 'Ed25519-SK'
    Assert-Refused 'W11 negative control unencrypted fixture' {
        & $module { param($Path) Assert-EmptyDenied $Path } $folder
    } 'rejects an empty passphrase'
    $saved = [IO.File]::ReadAllBytes("$alternate.pub")
    [IO.File]::WriteAllBytes("$alternate.pub", [IO.File]::ReadAllBytes("$target.pub"))
    Assert-Refused 'W12 unrelated companion file' { Use-HotStoneKey -Path $alternate } 'does not match'
    [IO.File]::WriteAllBytes("$alternate.pub", $saved)
    Use-HotStoneKey -Path $alternate
    Assert-Case 'W13 existing key and literal path' ((Get-HotStoneKeyFingerprint) -cne $pin)
    [IO.File]::AppendAllText($alternate, 'changed')
    Assert-Refused 'W14 changed private key' { Copy-HotStonePublicKey } 'key changed'
    [IO.File]::Delete($alternate)
    [IO.File]::Delete("$alternate.pub")
    if ($InteractiveKey) {
        Use-HotStoneKey -Path $target
    } else {
        New-TestIdentity $folder
        Use-HotStoneKey -Path $alternate
    }
    $login = Get-HotStoneKeyFingerprint
    $client = (& $module { $script:Clip }).Split(' ')[1]
    $blob = $line.Split(' ')[1]
    $pair = "LOGIN $login" + [char]10 + "HOST $blob"
    $example = @{ Server = '192.0.2.42'; Port = 2223; User = 'phaseone' }
    Assert-Refused 'W15 shell metacharacter in server' {
        Connect-HotStone -Server 'example.com;test' -Port 2223 -User phaseone
    } 'server address'
    Assert-Refused 'W16 out-of-range port' { Connect-HotStone -Server 'example.org' -Port 0 -User phaseone } 'Port'
    & $module { param($Pair) $script:Clip = $Pair; $script:Answers.Enqueue('') } ($pair + [char]10 + 'extra')
    Assert-Refused 'W17 extra clipboard line' { Connect-HotStone @example } 'two lines'
    & $module { param($Pair) $script:Clip = $Pair; $script:Answers.Enqueue('') } ($pair.Replace($login, ('SHA256:' + 'A' * 43)))
    Assert-Refused 'W18 wrong login key' { Connect-HotStone @example } 'Wrong login key'
    & $module { param($Pair) $script:Clip = $Pair; $script:Answers.Enqueue('') } ($pair.Replace($blob, ('A' * 68)))
    Assert-Refused 'W19 non-Ed25519 host key' { Connect-HotStone @example } 'single Ed25519'
    & $module { param($Pair) $script:Clip = $Pair; $script:Answers.Enqueue(''); $script:Answers.Enqueue('') } $pair
    Connect-HotStone @example
    Assert-Refused 'W20 declined host, no retry' { Connect-HotStone -Retry } 'No verified settings'
    $profile9 = "SERVER 192.0.2.42" + [char]10 + "PORT 2223" + [char]10 + "USER phaseone" + [char]10 + $pair
    Assert-Refused 'W28 reject a trailing command' { Connect-HotStone -Setup ($profile9+[char]10+'extra') } 'Incomplete'
    Assert-Refused 'W29 reject malformed server' { Connect-HotStone -Setup ($profile9.Replace('192.0.2.42','host;test')) } 'Incomplete'
    Assert-Refused 'W30 reject malformed user' { Connect-HotStone -Setup ($profile9.Replace('phaseone','bad name')) } 'Incomplete'
    Assert-Refused 'W31 reject invalid port' { Connect-HotStone -Setup ($profile9.Replace('2223','65536')) } 'Port'
    Assert-Refused 'W32 reject mismatched login' { Connect-HotStone -Setup ($profile9.Replace($login, ('SHA256:' + 'A' * 43))) } 'Wrong login key'
    Assert-Refused 'W33 reject malformed key' { Connect-HotStone -Setup ($profile9.Replace($blob, ('A' * 68))) } 'single Ed25519'
    & $module { $script:Clip = 'old text'; $script:Answers.Enqueue('') }
    Connect-HotStone -Setup $profile9
    Assert-Refused 'W34 declined profile cannot switch' { Connect-HotStone -Switch } 'No verified settings'
    if ($Loopback) {
        $fixture = [Diagnostics.Process]::new()
        $info = $fixture.StartInfo
        $info.FileName = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
        $info.WorkingDirectory = $src
        $info.Arguments = '-d Ubuntu-24.04 -- python3 -B tools/windows_loopback.py'
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $started = $fixture.Start()
        if (-not $started) { throw 'WSL fixture unavailable.' }
        $fixture.StandardInput.WriteLine($client)
        $fixture.StandardInput.Close()
        $portText, $hostBlob = (Read-FixtureLine $fixture).Split(' ')
        $connection = @{ Server = '127.0.0.1'; Port = [int]$portText; User = 'phaseone' }
        $valid = "LOGIN $login" + [char]13 + [char]10 + "HOST $hostBlob"
        & $module {
            param($Pair)
            # Replace only the address guard within this test. Never leave loopback.
            function script:Assert-Server([string]$Server) {
                if ($Server -cne '127.0.0.1') { throw 'Only loopback is allowed.' }
            }
            $script:Clip = 'unrelated text'
            $script:Messages.Clear()
            $script:PSNativeCommandUseErrorActionPreference = $true
            1..4 | ForEach-Object { $script:Answers.Enqueue('y') }
        } $valid
        $before = $PWD.Path
        $block = @('& {', "Connect-HotStone -Setup @'", "SERVER 127.0.0.1", "PORT $portText", 'USER phaseone', $valid, "'@", '}') -join ([string][char]13 + [char]10)
        & ([scriptblock]::Create($block))
        Assert-Case 'W21 one literal block, authenticated Linux exit 127' ((Read-FixtureLine $fixture) -eq 'authenticated 127')
        $message = & $module { $script:Messages -join [char]10 }
        Assert-Case 'W35 command not found explains Windows and Linux' (
            $message.Contains('status 127') -and $message.Contains('command was not found') -and
            $message.Contains('Connect-HotStone -Retry') -and $message.Contains('[B | PowerShell]') -and
            $message.Contains('[B | Linux]') -and -not $message.Contains('Connection failed') -and
            -not $message.Contains('[OK] Login test finished'))
        Assert-Refused 'W36 no switch on 127' { Connect-HotStone -Switch } 'Complete a verified login'
        Assert-Refused 'W37 no confirm on 127' { Connect-HotStone -Confirm } 'Complete a verified login'
        Connect-HotStone -Retry
        Assert-Case 'W22 fresh retry' ((Read-FixtureLine $fixture) -eq 'authenticated 0' -and
            (& $module { $script:Endpoint.Tested }))
        & $module { $script:Messages.Clear() }
        Connect-HotStone -Retry
        $message = & $module { $script:Messages -join [char]10 }
        Assert-Case 'W38 failed retry invalidates earlier success' (
            (Read-FixtureLine $fixture) -eq 'authenticated 1' -and
            $message.Contains('status 1.') -and -not $message.Contains('command was not found') -and
            -not $message.Contains('Login test finished') -and -not (& $module { $script:Endpoint.Tested }))
        Assert-Refused 'W39 failed retry blocks switch' { Connect-HotStone -Switch } 'Complete a verified login'
        Connect-HotStone -Retry
        Assert-Case 'W40 clean login after failure' ((Read-FixtureLine $fixture) -eq 'authenticated 0')
        & $module {
            foreach ($answer in 'y', 'cancel', 'y', 'SWITCH', 'y', 'SWITCH', 'y', 'CONFIRM', 'y', 'CONFIRM') {
                $script:Answers.Enqueue($answer)
            }
        }
        Connect-HotStone -Switch
        & $module { $script:Messages.Clear() }
        Assert-Refused 'W41 failed switch is never a successful login' { Connect-HotStone -Switch } 'verify --switch-openssh'
        Assert-Case 'W42 check the timer after a switch error' ((Read-FixtureLine $fixture) -eq 'authenticated 1' -and
            (& $module { ($script:Messages -join ' ').Contains('switch status and timer') }))
        Connect-HotStone -Switch
        Assert-Case 'W26 switch uses one new session after explicit consent' ((Read-FixtureLine $fixture) -eq 'authenticated 0')
        Assert-Refused 'W43 confirm with exit 127 is a handover failure' { Connect-HotStone -Confirm } 'verify --confirm'
        Assert-Case 'W44 command sent in own session' ((Read-FixtureLine $fixture) -eq 'authenticated 127')
        Connect-HotStone -Confirm
        Assert-Case 'W27 confirmation uses a separate new session' ((Read-FixtureLine $fixture) -eq 'authenticated 0')
        & $module {
            param($Pair)
            $script:Clip = 'unrelated text'
            $script:Answers.Enqueue('y')
        } $pair
        Assert-Refused 'W23 mismatched server key' { Connect-HotStone -Setup ($profile9.Replace('192.0.2.42','127.0.0.1').Replace('PORT 2223',"PORT $portText")) } 'SSH ended without a reliable login result'
        Assert-Case 'W24 host mismatch stopped before authentication' (
            (Read-FixtureLine $fixture) -eq 'refused' -and $fixture.WaitForExit(5000) -and $fixture.ExitCode -eq 0)
        Assert-Case 'W25 working directory restored' ($PWD.Path -ceq $before)
    }
    Write-Host "PASS $counter checks on PowerShell $($PSVersionTable.PSVersion)"
} finally {
    if ($fixture) {
        if ($started -and -not $fixture.HasExited) { $fixture.Kill() }
        $fixture.Dispose()
    }
    foreach ($path in $target, "$target.pub", $alternate, "$alternate.pub") {
        [IO.File]::Delete($path)
    }
    if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder) }
    [IO.Directory]::Delete($work)
    Remove-Module HotStone -ErrorAction SilentlyContinue
}
