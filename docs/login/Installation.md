# Install the HotStone SSH server on Debian 13 (amd64)

**Preview 12-4** · `hotstone-login 0.1.0~preview.12-4` · Debian 13 amd64 with systemd. The same setup works on physical servers and virtual machines.

[Installation archive](https://docs.libsshhs.org/guides/hotstone/hotstone-server-setup_0.1.0~preview.12-4_debian13-amd64.tar.gz) · [SHA-256 checksum](https://docs.libsshhs.org/guides/hotstone/hotstone-server-setup_0.1.0~preview.12-4_debian13-amd64.tar.gz.sha256) · [Windows helper](https://docs.libsshhs.org/guides/hotstone/windows-session-12-2.txt)

**Window A · Server terminal** — the SSH session or server console running setup. Keep it open until you have tested a fresh login. Any SSH client with an interactive terminal can show the instructions.

**Window B · Your computer** — a separate local terminal you open in Step 4. In Windows PowerShell, `PS C:\…>` means you are on your PC. After login, a prompt such as `alex@server:~$` means you are on the server.

## 1. Download, verify and start in Window A

1. **Server terminal (A).** Sign in using your existing access. Run `id -u` and press Enter. If the result is `0`, continue. Otherwise type `sudo -i` and press Enter, or use `su -` if you have the root password. After authentication, check that `id -u` prints `0`.
2. **Root shell (A).** This standalone preview is unsigned. Compare the SHA-256 value below with a trusted copy before running it. Paste the entire block and press Enter. It installs wget and CA certificates if needed, downloads the archive into a new directory and checks its contents.

```sh
if ! command -v wget >/dev/null 2>&1 || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    apt-get update && apt-get install -y --no-install-recommends wget ca-certificates
fi &&
work=$(mktemp -d) &&
cd "$work" &&
wget -O hotstone.tar.gz 'https://docs.libsshhs.org/guides/hotstone/hotstone-server-setup_0.1.0~preview.12-4_debian13-amd64.tar.gz' &&
echo 'b2d8d9e7d3bbbdcdf74561201a7539bc5064cdda8659a68d98a433bf61fe0927  hotstone.tar.gz' | sha256sum --strict -c - &&
tar -xzf hotstone.tar.gz &&
cd 'hotstone-server-setup_0.1.0~preview.12-4_debian13-amd64' &&
sha256sum --strict -c SHA256SUMS
```

3. **Same root shell (A).** Wait for `hotstone.tar.gz: OK`, an `OK` for every file and the shell prompt. Stop on any error. Stay in the extracted directory. For a fresh installation paste the next command and press Enter.

```sh
/bin/sh ./install.sh --lang en
```

4. **Setup (A).** Review any missing Debian packages. Type `Y` and press Enter to install them. Wait for the account screen. These prerequisites remain installed if you cancel.

## 2. Choose the Linux account in Window A

1. **Setup (A).** Root installs HotStone. Choose a separate, non-root Linux account for future SSH logins. Select an existing account or create one and press Enter.
2. **Setup (A).** For a new account enter the name and, when asked, the Linux password twice. Press Enter after each entry. Grant administrator privileges only if this person should manage the server. An OpenSSH switch requires sudo permissions.

## 3. Set the address and port in Window A

1. **Setup (A).** Choose the server interface and an unused TCP port. Press Enter after each answer. `0.0.0.0` means all IPv4 interfaces. Keep the existing SSH port available during setup.
2. **Setup (A).** At **PC destination**, enter the IP address or DNS name your computer uses to reach the server, without a username or port. Press Enter. For example, enter `server.example.org`. Leave out wildcard addresses such as `0.0.0.0`.
3. **Server or provider firewall.** Check that your computer can reach the chosen port. Setup leaves your firewall and port forwarding unchanged. Step 7 tests the route from your computer.

## 4. Choose an Ed25519 file or FIDO2 key

1. **Setup (A).** Select your computer’s operating system and press Enter. Choose `1` for a new Ed25519 file or `2` for an existing file. On Windows choose `3` for a new FIDO2 credential or `4` to reuse a HotStone FIDO2 key. Press Enter. The USB option needs a compatible Ed25519-SK device with a PIN and the protected file on your PC.
2. **Windows PC.** Press Windows + R, enter the following command and press Enter. Wait for the local `PS` prompt in the new PowerShell window (B). Keep B open for the entire setup. Linux and macOS users can skip to the instructions below.

```powershell
powershell -NoProfile
```

3. **Setup (A).** Press Enter to display the verification block. Select only the code from `& {` through the final `}` on its own line. Some terminals copy selected text automatically. Otherwise choose **Copy** in the terminal menu. Avoid Ctrl+C in A because it can interrupt setup. If prompted, select **Keep working** and press Enter.
4. **PowerShell (B).** Use **Paste** at the PS prompt and press Enter once. PowerShell downloads `windows-session-12-2.txt` automatically from docs.libsshhs.org and verifies its SHA-256. Wait for `[OK] Text verified`. To inspect the text, type `V` and press Enter. If you trust the source, type `LOAD` and press Enter. Wait for `[READY]` before switching back to A.
5. **Setup (A).** Type `READY` and press Enter. If B did not say `[READY]`, type `R` in A and press Enter to retry. Choose `O` only for offline use with `client/windows/windows-session-12-2.txt` already on your PC. If PowerShell asks for a file path unexpectedly, press Ctrl+C in B and return to A for the download option.
6. **PowerShell (B).** At the local PS prompt type only the command shown in A and press Enter. For options 1 and 2 use `New-HotStoneKey` or `Use-HotStoneKey`. For option 3 insert your USB key and run `New-HotStoneKey -Fido2`. For option 4 run `Use-HotStoneKey -Fido2` and select the existing file without `.pub`. Enter the USB PIN only in the local security dialog and touch the device when asked. For a new file, choose a separate passphrase of at least 12 characters (up to 128 for a regular file). Press Enter after each entry and unlock it once more for the file check.
7. **PowerShell (B).** Wait for `Public key copied to clipboard.` If needed, run `Copy-HotStonePublicKey` and press Enter. If copying fails, copy the complete single line starting with `sk-ssh-ed25519@openssh.com` for FIDO2 or `ssh-ed25519` for a file key. Leave the private file and passphrase on your PC.
8. **Setup (A).** At the public key field choose **Paste** once from the terminal menu. Wait for `****` before pressing Enter. If the field is empty, repeat the copy in B and paste in A. The four stars only confirm that the field has input. Never paste the fingerprint. If you kept the saved key, skip pasting and compare the fingerprints.
9. **Both windows.** Compare the full login key fingerprint beginning with `SHA256:`. In B, `Get-HotStoneKeyFingerprint` displays it again. In A choose Yes and press Enter only if every character matches.

**Linux or macOS**

1. **Setup (A).** Press P in the command viewer to display the complete block. Select the original block and use Copy if needed. Press Enter twice to leave the copy view and the viewer.
2. **Local terminal (B).** Paste the block and press Enter. Follow the key prompts and copy the full public `ssh-ed25519` line. In A paste once into the public key field. Wait for `****`, press Enter and compare the full fingerprints.

## 5. Choose services in Window A

1. **Setup (A).** Select option 2 to keep the current SSH access. If you intend to replace OpenSSH, select option 1 when offered. Press Enter. This prepares a switch for Step 8. OpenSSH keeps running during the login test.
2. **Setup (A).** If only option 2 appears, read the reason on screen. Check your SFTP, banner and startup choices. Press Enter after each answer. Keep an independent provider console available before changing remote access.

## 6. Review and test in Window A

1. **Setup (A).** Check the account, address, port and key. To revise a choice, type `EDIT` and press Enter. To install, type `INSTALL` and press Enter.
2. **Setup (A).** Wait while setup checks the packages and tests a Linux session with a temporary software key before activation. Step 7 tests your own key. When it appears, note the server host key fingerprint. It identifies the server. Step 4 identified your login key.
3. **If a test fails in A**, keep your original session. Read the instructions on screen and note the log path. Resolve the reported error before attempting an OpenSSH switch.

## 7. Test a new login from Window B

1. **Setup (A).** Press Enter to display the connection block. On Windows, copy from `& {` through the final `}` as in Step 4. On Linux or macOS press P in the viewer and copy the original block.
2. **Local terminal (B).** Paste the block at your local prompt and press Enter. If you closed PowerShell, use `R` in A to reload the tools first. Check the user, address, port and server fingerprint against A. In PowerShell type `Y` and press Enter only for an exact match. Unlock your local file. For FIDO2, enter your PIN in the Windows security dialog and touch the USB key when prompted. Wait for the Linux shell.
3. **Linux shell (B).** Wait for the server prompt. Type `id -un` and press Enter. Expect the account chosen in Step 2. If switching OpenSSH, run `sudo -l` and press Enter. Check the required permissions using F3 in A.
4. **Linux shell (B).** After successful checks type `exit` and press Enter. Wait for the local prompt. In PowerShell, look for `[OK]` and `PS C:\…>` before running another HotStone command.
5. **If PowerShell (B) shows [RETRY]**, status 127 can mean Linux could not find the last command you typed. At the local PS prompt run `Connect-HotStone -Retry` and press Enter. Repeat the checks above. For a host key mismatch stop and verify the host independently.
6. **Setup (A).** Press Enter and report your result. Choose 1 after successful checks, 2 for help or 3 to finish without switching. If you kept OpenSSH, proceed to Step 9.

## 8. Optional OpenSSH switch and recovery timer

1. **Setup (A).** Keep this session and the provider console available. Other users, jobs and tunnels can lose their OpenSSH connections. Start the switch only when ready.
2. **Local PowerShell (B).** Wait for `PS C:\…>`. If you still see a Linux prompt, finish Step 7 first. Type the following command and press Enter. Linux and macOS users should follow the new connection block shown in A for each action.

```powershell
Connect-HotStone -Switch
```

3. **PowerShell (B).** Compare the four connection details with A. For a complete match type `Y`, then `SWITCH` when asked. Press Enter after each answer. Unlock your file. For FIDO2, use the Windows PIN prompt and touch the key. If sudo asks, enter your Linux password. When OpenSSH stops, a five-minute recovery timer starts.
4. **Setup (A).** Once B returns to PowerShell, press Enter in A and check the remaining time. If A requests confirmation, return to the local PS prompt in B. Type this command and press Enter to start a second fresh login.

```powershell
Connect-HotStone -Confirm
```

5. **PowerShell (B).** Compare the details again. If they match, enter `Y`, then `CONFIRM` when prompted. Press Enter after each answer. Complete the file and USB prompts again. Wait for `New HotStone connection confirmed` and verify the result in A.
6. **Setup (A).** If the switch fails, check the status before retrying. F3 shows recovery instructions. A timeout or reboot before confirmation restores the previous OpenSSH settings.

## 9. Verify the service and finish

1. **Setup (A).** Check the service table. Choose 2 for reconnect instructions or 3 for the log. Select 1 and press Enter to finish. The shell retains a summary.
2. **Your computer (B).** Verify another login before closing A. In the same local PowerShell window you can use `Connect-HotStone -Retry`. Press Enter. On the server, check the account with `id -un`.
3. **Server shell.** Paste the following line and press Enter. Repeat the check after the next planned reboot.

```sh
systemctl --no-pager show -p Id,ActiveState,UnitFileState hotstone-login.service ssh.service ssh.socket hotstone-login-restore-openssh.service
```

4. **Server shell.** Expect `hotstone-login.service` to be `active` and, with automatic startup, `enabled`. After a confirmed switch the two OpenSSH network units and the restore service should be `inactive` and `disabled`. If you kept OpenSSH, its previous settings remain in effect.

## Upgrade or change settings later

1. **Server console or separate administration session (A).** For an upgrade from Preview 9, 10, 11, 12-1 or 12-2, use a verified OpenSSH connection or server console independent of HotStone. Keep it open. Repeat only the download and checks in Step 1. In the extracted directory use this command as root and press Enter. The installer checks access before replacing running code and reuses your saved settings.

```sh
/bin/sh ./install.sh --lang en --apply
```

2. **Server shell (A).** Wait for the test log. Run `dpkg-query -W hotstone-login` and press Enter. Expect `0.1.0~preview.12-4`. Verify a fresh login from B before closing A.
3. **Server shell (A).** For later changes run `sudo hotstone-login-setup --lang en` and press Enter. The configuration is in `/etc/hotstone-login/server.toml`. Test again after any changes.

[Client profiles and file transfers](https://docs.libsshhs.org/persistent-login.html) · [Download options and signed APT packages](https://libsshhs.org/download.html#deb)
