# Connect to the HotStone SSH server

[Install Preview 12-4 on Debian 13 amd64](Installation.md) before configuring a client. The profiles below use regular Ed25519 files. For FIDO2 use the [Windows PowerShell instructions](https://docs.libsshhs.org/hotstone-login.html#login-key). Keep your original server terminal available until you have tested a separate login.

## 1. Test the connection

1. **Server setup (A).** On Step 7, display the connection block. Compare your login account, address, port and server host key fingerprint with the values in your second window.
2. **Local terminal on your computer (B).** Paste the block at the local prompt and press **Enter**. In Windows PowerShell, confirm matching details with `Y` and **Enter**. Unlock the login key when prompted.
3. **Server shell in B.** Enter `id -un` and press **Enter**. Expect the account chosen in Step 2. With the banner enabled, its hostname, host key fingerprint and account appear above the shell prompt. Type `exit` and press **Enter** to return to the local terminal.
4. **Server setup (A).** Report the result and follow the instructions in Steps 8 and 9. Run PowerShell commands only after the local `PS` prompt returns in B.

<a id="unifiedssh-unter-windows"></a>

## Connect using UnifiedSSH on Windows

1. **Windows PC, File Explorer.** Extract the whole UnifiedSSH portable ZIP and open `UnifiedSSH.exe` in the extracted folder. For an existing registered .6, close the application and run the .7 update instead. [Portable 1.19.1-hotstone.7](https://docs.libsshhs.org/guides/hotstone/UnifiedSSH-1.19.1-hotstone.7-windows-x64.zip) · [Update for existing installations](https://docs.libsshhs.org/guides/hotstone/UnifiedSSH-Update-1.19.1-hotstone.7-x64.exe)
2. **Windows PC, UnifiedSSH host editor.** Enter the reachable address, TCP port and ordinary Linux account shown by the server installer. Select the local private key corresponding to the fingerprint you verified during setup. Open **Connect in new tab**. Compare the host fingerprint before accepting a new host.
3. **New UnifiedSSH terminal tab.** Type `id -un` and press **Enter**. Check the account. The .7 terminal displays the server’s authentication messages and remote shell output. The HotStone server’s interactive ASCII banner includes the server hostname, host key fingerprint and account. A server with no greeting opens its ordinary shell. Exec and SFTP keep their normal output.

## 2. Register a profile for the HotStone CLI

1. **Debian client PC terminal.** Install `hotstone-client` from the signed project source. Expect revision `0.1.0~preview.1-4`. On a Windows PC, extract the command-line client ZIP (revision 3) and open Windows PowerShell in its directory. [APT source and package commands](https://libsshhs.org/download.html#deb) · [Windows CLI archive](https://docs.libsshhs.org/guides/hotstone/hotstone-client-0.1.0-preview.1-r3-windows-x64.zip)
2. **Server terminal, signed in as the chosen Linux account.** Paste this command and press **Enter**. Save the single public line in a text file named `hotstone-host.pub` on your PC. Use the existing trusted SSH session or server console to obtain it. The installer separately displays this server key’s SHA-256 fingerprint.

   ```sh
   cat /etc/hotstone-login/host_ed25519.pub
   ```

3. **Windows PowerShell in the extracted CLI folder.** Save the public file from Step 2 in your Windows home directory. Paste this block and press **Enter**. At each prompt, type the value used during installation and press **Enter**. The private key path is local to this PC. Use the complete permanent **server** fingerprint shown by Window A.

   ```powershell
   $serverName = Read-Host "Reachable server IP or DNS name"
   $port = [int](Read-Host "HotStone TCP port")
   $linuxUser = Read-Host "Linux login account"
   $identity = (Read-Host "Full path to your private key on this PC").Trim().Trim('"')
   $hostPin = Read-Host "Verified server host key fingerprint (SHA256:...)"
   .\hotstone.cmd profile work --host $serverName --port $port --user $linuxUser --identity "$identity" --host-key "$HOME\hotstone-host.pub" --fingerprint $hostPin
   ```

4. **Same PowerShell window.** Paste `.\hotstone.cmd shell work` and press **Enter**. Enter the key passphrase when asked. Run `id -un` in the new shell to verify the login. On Debian the corresponding registered-profile command is `hotstone shell work`. The Debian revision 4 CLI also prints its own connection information at interactive login.
5. **UnifiedSSH, optional HotStone profile.** In PowerShell in the portable UnifiedSSH folder, paste `.\UnifiedSSH.exe --hotstone work` and press **Enter**. Enter the passphrase in UnifiedSSH. The saved entry appears under **Hosts**. A HotStone JSON profile pins the endpoint and public host key and selects the libsshHS backend. Existing entries that point directly to a private key use libssh2.

## 3. Run commands and transfer files

On the **PC, in the Windows CLI folder**, paste one command at a time and press **Enter**. Use an existing local file for the upload example. The command returns its remote exit status. File transfers use the login account’s permitted SFTP paths.

```powershell
.\hotstone.cmd exec work 'uname -a && id'
.\hotstone.cmd ls work
.\hotstone.cmd put work .\report.txt report.txt
.\hotstone.cmd get work report.txt .\downloaded-report.txt
```

## 4. Manage the server

1. **Server terminal (A).** Type `sudo hotstone-login-setup --lang en` and press **Enter**. Review the saved settings for the address, port, authorized key, SFTP and banner. The installer stores your settings in `/etc/hotstone-login/server.toml`.
2. **Server terminal (A).** Run `sudo journalctl -u hotstone-login.service -n 40 --no-pager` and press **Enter** to see recent service activity.
3. **Your computer (B).** Update the saved profile if the address or port changed. Test a new connection and run `id -un` on the server. Press **Enter** and check the account name before closing A.

Preview 12-4 uses one Linux account and one authorized Ed25519 or FIDO2 Ed25519-SK key. Its optional OpenSSH switch restores the previous settings if confirmation expires. [OpenSSH switch and reboot verification](https://docs.libsshhs.org/hotstone-login.html#handover)
