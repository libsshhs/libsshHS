# The test server refuses administrators. Run the tests under an ordinary account of this disposable runner.
$ErrorActionPreference = 'Stop'
$name = 'ci-tester'
$secret = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)) + 'aA1!'
$password = ConvertTo-SecureString $secret -AsPlainText -Force
New-LocalUser $name -Password $password | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member $name -ErrorAction SilentlyContinue
foreach ($folder in $PWD.Path, $env:RUNNER_TEMP) { icacls $folder /grant "${name}:(OI)(CI)M" /Q | Out-Null }
$keep = @{}
foreach ($key in 'PATH', 'INCLUDE', 'LIB', 'LIBPATH', 'VCToolsVersion', 'VCToolsInstallDir', 'VCINSTALLDIR', 'WindowsSdkDir',
                 'WindowsSDKVersion', 'UniversalCRTSdkDir', 'UCRTVersion', 'OPENSSL_DIR', 'RUNNER_TEMP') {
    $keep[$key] = [Environment]::GetEnvironmentVariable($key)
}
$keep | ConvertTo-Json | Set-Content "$env:RUNNER_TEMP\env.json"
# Hosts of the DLLs run with hardware shadow stacks where this machine offers them.
powershell.exe -NoProfile -Command 'Set-ProcessMitigation -Name python.exe -Enable UserShadowStack'
$tests = "$PSScriptRoot\windows_tests.ps1"
$log = "$env:RUNNER_TEMP\tests.log"
$p = Start-Process (Get-Process -Id $PID).Path -Credential ([pscredential]::new($name, $password)) -LoadUserProfile `
    -WorkingDirectory $PWD.Path -PassThru -RedirectStandardOutput $log -RedirectStandardError "$log.err" `
    -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tests, "$env:RUNNER_TEMP\env.json"
$null = $p.Handle
if (-not $p.WaitForExit(1500000)) { $p.Kill($true) }
Get-Content $log, "$log.err"
Remove-LocalUser $name
exit $p.ExitCode
