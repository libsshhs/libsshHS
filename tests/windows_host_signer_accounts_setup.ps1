# TXT-PRIV-W2 test bench, temporary. Run once in an elevated PowerShell (Run as administrator).
#
# 1. Creates a standard worker account with a random password that is never shown or stored
#    and the test folder.
# 2. Writes <Root>\ready. Whenever the non-elevated tester run (tests/windows_host_signer_accounts.py)
#    drops a <Root>\launch-<id> request, starts the worker launcher as that account through
#    Secondary Logon, until the tester writes <Root>\done or the timeout expires.
# 3. Removes the worker processes, profile, account and the test folder again.
#
# Leftovers of an interrupted earlier run (account with this script's description, folder with
# its ready marker) are removed first. -CleanupOnly stops after that.

param(
    [string]$Worker = "hs-worker",
    [string]$Root = "C:\HotStoneTest",
    [int]$TimeoutMinutes = 20,
    [switch]$CleanupOnly
)
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell."
}
$tester = $identity.User.Value
$marker = "libsshHS TXT-PRIV-W2 temporary worker"

# A click into the console would pause this script (QuickEdit selection). Turn that off.
try {
    Add-Type -Namespace HsConsole -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int n);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out uint m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, uint m);
"@
    $stdin = [HsConsole.Native]::GetStdHandle(-10)
    $mode = 0
    if ([HsConsole.Native]::GetConsoleMode($stdin, [ref]$mode)) {
        [void][HsConsole.Native]::SetConsoleMode($stdin, ($mode -band (-bnot 0x40)) -bor 0x80)
    }
} catch { }

function Remove-Bench([string]$sid) {
    Write-Host "Aufraeumen ..."
    if ($sid) {
        Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -like "*\$Worker" } | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue | Remove-CimInstance -ErrorAction SilentlyContinue
    }
    if (Get-LocalUser -Name $Worker -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Worker }
    if (Test-Path $Root) { Remove-Item -Recurse -Force $Root }
    $left = @()
    if (Get-LocalUser -Name $Worker -ErrorAction SilentlyContinue) { $left += "Konto" }
    if (Test-Path $Root) { $left += $Root }
    if ($sid -and (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue)) { $left += "Profil" }
    if ($left) { Write-Host ("Nicht entfernt: " + ($left -join ", ")) } else { Write-Host "Alles entfernt." }
}

$existing = Get-LocalUser -Name $Worker -ErrorAction SilentlyContinue
if ($existing -and $existing.Description -ne $marker) {
    throw "Account $Worker exists and was not created by this script. Nothing was changed."
}
if ((Test-Path $Root) -and -not (Test-Path "$Root\ready")) {
    throw "$Root exists and was not created by this script. Nothing was changed."
}
if ($existing -or (Test-Path $Root)) {
    Write-Host "Reste eines abgebrochenen Laufs gefunden."
    Remove-Bench $(if ($existing) { $existing.SID.Value } else { $null })
}
if ($CleanupOnly) { return }

$workerSid = $null
try {
    # Random password, never displayed or written anywhere. It only lives in this process.
    $bytes = New-Object byte[] 48
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + "aA1!") -AsPlainText -Force
    [Array]::Clear($bytes, 0, $bytes.Length)
    New-LocalUser -Name $Worker -Password $password -PasswordNeverExpires -UserMayNotChangePassword `
        -AccountNeverExpires -Description $marker | Out-Null
    $credential = New-Object Management.Automation.PSCredential ("$env:COMPUTERNAME\$Worker", $password)
    $workerSid = (Get-LocalUser -Name $Worker).SID.Value
    Add-LocalGroupMember -SID "S-1-5-32-545" -Member $Worker

    # Tester owns the folder; the worker may only read and execute, and write to worker-out.
    New-Item -ItemType Directory -Force $Root, "$Root\worker-out" | Out-Null
    icacls $Root /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${tester}:(OI)(CI)F" "*${workerSid}:(OI)(CI)RX" | Out-Null
    icacls "$Root\worker-out" /grant "*${workerSid}:(OI)(CI)M" | Out-Null

    Set-Content -Path "$Root\ready" -Value $workerSid -Encoding ascii
    Write-Host "bereit: Worker $Worker ($workerSid). Warte auf den Testlauf (hoechstens $TimeoutMinutes Minuten) ..."
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while (-not (Test-Path "$Root\done") -and (Get-Date) -lt $deadline) {
        foreach ($request in Get-ChildItem -Path $Root -Filter "launch-*" -File) {
            Remove-Item $request.FullName
            Write-Host "Starte Worker als $Worker ($($request.Name))"
            $id = $request.Name.Substring(7)
            try {
                Start-Process -FilePath "$Root\venv\Scripts\python.exe" -ArgumentList "-B", "-I", "`"$Root\worker_launch.py`"" `
                    -WorkingDirectory "$Root\worker-out" -Credential $credential -LoadUserProfile -WindowStyle Hidden `
                    -RedirectStandardOutput "$Root\worker-out\launcher-$id.out" -RedirectStandardError "$Root\worker-out\launcher-$id.err"
            } catch {
                Write-Host "Start fehlgeschlagen: $_"
                Set-Content -Path "$Root\worker-out\launch-error-$id.txt" -Value ($_ | Out-String) -Encoding utf8
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if (Test-Path "$Root\done") { Write-Host ("Testlauf: " + (Get-Content "$Root\done" -Raw).Trim()) }
    else { Write-Host "Zeitlimit erreicht, es wird aufgeraeumt." }
}
finally {
    $credential = $null; $password = $null
    Remove-Bench $workerSid
}
