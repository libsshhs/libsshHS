# Run from the repository root after tools/m1_build.py. The argument names the saved build environment.
(Get-Content $args[0] | ConvertFrom-Json -AsHashtable).GetEnumerator() | Where-Object Value | ForEach-Object { Set-Item "env:$($_.Key)" $_.Value }
$env:USERNAME = [Environment]::UserName
$env:USERPROFILE = [Environment]::GetFolderPath('UserProfile')
$env:APPDATA = "$env:USERPROFILE\AppData\Roaming"
$env:LOCALAPPDATA = "$env:USERPROFILE\AppData\Local"
$env:TEMP = $env:TMP = "$env:LOCALAPPDATA\Temp"
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
Write-Output "Account $env:USERNAME, administrator: $admin"
$PSNativeCommandUseErrorActionPreference = $false
$ErrorActionPreference = 'Continue'
$env:PATH = "$env:SystemRoot\System32\OpenSSH;$env:PATH"
$sdk = 'packages\m5\0.12.0-beta.4\windows-x64\bin'
$client = (Resolve-Path "client\$sdk\sshhs_client.dll").Path
$server = (Resolve-Path "server\$sdk\sshhs_server.dll").Path
$gitssh = "$env:ProgramFiles\Git\usr\bin\ssh.exe"
$script:failed = 0
function Test-Case($name) {
    $log = "$env:RUNNER_TEMP\$name.log"
    $p = Start-Process python -ArgumentList (@('-B') + $args) -NoNewWindow -PassThru -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { $p.Kill($true); $code = 'timeout' } else { $code = $p.ExitCode }
    if ($code -eq 0) { Write-Output "PASS $name" } else {
        $script:failed++
        $tail = (Get-Content $log, "$log.err" -ErrorAction SilentlyContinue | Select-Object -Last 14) -join "`n"
        Write-Output "FAIL $name ($code)" $tail
        Write-Output ("::error title=$name::" + $tail.Replace('%', '%25').Replace("`n", '%0A'))
    }
}
python -c "import ctypes as C; k=C.WinDLL('kernel32'); k.GetCurrentProcess.restype=C.c_void_p; v=C.c_uint32(); k.GetProcessMitigationPolicy(C.c_void_p(k.GetCurrentProcess()),15,C.byref(v),C.c_size_t(4)); print('Shadow stacks: machine',k.IsUserCetAvailableInEnvironment(0),'process policy',hex(v.value))"
Test-Case abi_surface tests\abi_surface.py --client $client --server $server
Test-Case key_import tests\m3_key_import.py
Test-Case audit_examples tests\audit_examples.py
Test-Case host_identity tests\m3_host_identity.py --library $server
Test-Case review tests\m4_review.py --client $client --server $server --slow
Test-Case host_signer tests\windows_host_signer.py --library $server
Test-Case endpoints tests\m5_windows_endpoints.py
Test-Case winsshd tests\m5_winsshd.py --sshd "$env:RUNNER_TEMP\OpenSSH-Win64\sshd.exe"
Test-Case sftp_close tests\m5_windows_sftp_close.py --second-ssh "`"$gitssh`""
exit $script:failed
