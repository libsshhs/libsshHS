# Windows PC only. Interactive OpenSSH PIN prompts remain in this console.
param([switch]$CheckOnly)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$log = Join-Path $root 'test-results\fido2-pc.txt'
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $log))
function Status([string]$Message) {
    [IO.File]::AppendAllText($log, $Message + [char]10, [Text.Encoding]::ASCII)
    Write-Host $Message -ForegroundColor Cyan
}
$work = $null
$child = $null
$success = $false
$start = $false
Push-Location -LiteralPath $root
try {
    Status '1. PC TEST / Temporary USB key check. Only this computer is involved.'
    $cmd = "import sys; sys.path.insert(0, 'src/hotstone-login'); import setup_windows as w; print(w.session_source())"
    $text = (python.exe -I -B -c $cmd) -join [char]10
    if ($LASTEXITCODE -ne 0 -or -not $text) { throw 'Local setup tools failed verification.' }
    $m = New-Module -Name HotStoneTest -ScriptBlock ([scriptblock]::Create($text))
    Import-Module $m -Force
    $work = & $m { New-PrivateFolder ([IO.Path]::GetTempPath()) }
    & $m {
        param($Dir)
        $script:KeyDirectory = $Dir
        function script:Copy-HotStonePublicKey { Write-Host '   Test only. Your clipboard stays unchanged.' }
    } $work
    $ssh = Join-Path ([Environment]::SystemDirectory) 'OpenSSH\ssh.exe'
    if ((& $ssh -Q key) -cnotcontains 'sk-ssh-ed25519@openssh.com') { throw 'Missing Ed25519-SK support.' }
    $wsl = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    & $wsl -d Ubuntu-24.04 -- python3 -B -c "import sys,os;sys.path.insert(0,'tools');import fido2_pc as f;assert os.getuid() and f.sha(f.ROOT/'vendor'/f.NATIVE)==f.NATIVE_SHA"
    if ($LASTEXITCODE -ne 0) { throw 'Check the local Linux test environment.' }
    if ($CheckOnly) { Status 'Preflight OK. No credential created.'; return }
    Status '2. Use your Thetis only. Do not set or reset a PIN. Cancel if unsure.'
    Write-Host '   At the file passphrase prompts use a temporary passphrase of 12+ characters.'
    Write-Host '   This is a separate secret. Never use your USB PIN as a file passphrase.'
    New-HotStoneKey -Fido2
    $line = & $m { Assert-Identity; $script:Identity.Public }
    $key = Join-Path $work 'hotstone-fido2'
    Status '3. Local file verified. Preparing the HotStone test on 127.0.0.1.'
    $child = [Diagnostics.Process]::new()
    $info = $child.StartInfo
    $info.FileName = $wsl
    $info.WorkingDirectory = $root
    # Drop supplementary groups and all capabilities before loading any project code.
    $info.Arguments = '-d Ubuntu-24.04 -u root -- /usr/bin/setpriv --reuid=nobody --regid=nogroup --clear-groups --inh-caps=-all --ambient-caps=-all --no-new-privs /usr/bin/python3 -I -B tools/fido2_pc.py'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $start = $child.Start()
    if (-not $start) { throw 'Local test service was not started.' }
    $child.StandardInput.WriteLine($line)
    $child.StandardInput.Close()
    $pending = $child.StandardOutput.ReadLineAsync()
    if (-not $pending.Wait(20000) -or $pending.Result -cnotmatch '^([0-9]{1,5}) ([a-z_][a-z0-9_-]*) (AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43})$') {
        throw 'No verified response from the local test service.'
    }
    $port = [int]$Matches[1]
    $user = $Matches[2]
    $hostBlob = $Matches[3]
    $known = Join-Path $work 'known_hosts'
    [IO.File]::WriteAllText($known, "hs-pc-test ssh-ed25519 $hostBlob" + [char]10, [Text.Encoding]::ASCII)
    Status '4. In this window unlock the test file again. Use the USB PIN when requested and touch the key.'
    $opts = @('-F','none','-S','none','-o','IdentitiesOnly=yes','-o','IdentityAgent=none',
        '-o','HostKeyAlgorithms=ssh-ed25519','-o','UserKnownHostsFile=known_hosts',
        '-o','GlobalKnownHostsFile=none','-o','StrictHostKeyChecking=yes','-o','HostKeyAlias=hs-pc-test',
        '-o','SecurityKeyProvider=internal','-o','PubkeyAcceptedAlgorithms=sk-ssh-ed25519@openssh.com',
        '-o','PreferredAuthentications=publickey','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no',
        '-o','UpdateHostKeys=no','-i',$key,'-p',[string]$port,($user + '@127.0.0.1'),'true')
    Push-Location -LiteralPath $work
    try {
        $env:SSH_ASKPASS_REQUIRE = 'never'
        & $ssh @opts
        $code = $LASTEXITCODE
    } finally { Pop-Location }
    if (-not $child.WaitForExit(10000) -or $code -ne 0 -or $child.ExitCode -ne 0) {
        Status "SSH test exit $code"
        throw 'The local FIDO2 login did not complete.'
    }
    $success = $true
    Status 'PASS. HotStone verified the FIDO2 signature, presence and user verification.'
} catch {
    Status 'STOP. No server settings changed. Leave this window open for the error message.'
    Write-Host $_.Exception.Message -ForegroundColor Yellow
} finally {
    if ($child) {
        if ($start -and -not $child.HasExited) { $child.Kill() }
        $child.Dispose()
    }
    if ($work) {
        foreach ($name in 'hotstone-fido2','hotstone-fido2.pub','known_hosts') {
            [IO.File]::Delete((Join-Path $work $name))
        }
        [IO.Directory]::Delete($work)
        Status 'Temporary test files removed.'
    }
    Pop-Location
}
if (-not $CheckOnly) { [void](Read-Host '5. Press Enter to close this test window') }
if (-not $success) { exit 1 }
