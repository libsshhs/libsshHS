# libsshHS installation and configuration

**SSH server and SSH client · Linux x86-64 and Windows 11 x64**

For daily access, see [Persistent SSH login with libsshHS](#persistent-ssh-login-with-libsshhs). The platform chapters below install the native SDK and verify it with a reference server and client.

| Operating system | Set up a server | Set up a client |
| --- | --- | --- |
| Debian 13 “trixie” · amd64 | [Debian SSH server](#ssh-server-on-debian-13) | [Debian SSH client](#ssh-client-on-debian-13) |
| Ubuntu 24.04 LTS · x86-64 | [Ubuntu SSH server](#ubuntu-server-prerequisites) | [Ubuntu SSH client](#ubuntu-client-prerequisites) |
| Fedora Linux 45 · x86-64 | [Fedora SSH server](#fedora-server-prerequisites) | [Fedora SSH client](#fedora-client-prerequisites) |
| AlmaLinux 9 · x86-64 | [AlmaLinux SSH server](#ssh-server-on-almalinux-9) | [AlmaLinux SSH client](#ssh-client-on-almalinux-9) |
| Red Hat Enterprise Linux 9 · x86-64 | [RHEL SSH server](#ssh-server-on-red-hat-enterprise-linux-9) | [RHEL SSH client](#ssh-client-on-red-hat-enterprise-linux-9) |
| Rocky Linux 9 · x86-64 | [Rocky Linux SSH server](#ssh-server-on-rocky-linux-9) | [Rocky Linux SSH client](#ssh-client-on-rocky-linux-9) |
| Oracle Linux 9 · x86-64 | [Oracle Linux SSH server](#ssh-server-on-oracle-linux-9) | [Oracle Linux SSH client](#ssh-client-on-oracle-linux-9) |
| Windows 11 · x64 | [Windows SSH server](#ssh-server-on-windows-11-x64) | [Windows SSH client](#ssh-client-on-windows-11-x64) |

For the four Enterprise Linux systems, see the [compatibility results](#enterprise-linux-9-compatibility-results). For a service or an existing application, jump to [Server operation](#server-operation) or [Application integration](#application-integration). For maintenance, see [Package and source alternatives](#package-and-source-alternatives), [Updates and troubleshooting](#updates-and-troubleshooting) or the [Verification record](#verification-record).

### What you are installing

HotStone ships separate SSH-2 client and server libraries. The project includes a reference listener called `hotstone-testserver`. The examples start it as an ordinary user on `127.0.0.1:2222`. It authenticates a key for the application account `hotstone` and runs the built-in command `hotstone-test`. It can also serve a test terminal or an SFTP directory. A general-purpose operating-system login shell, PAM integration or a production service requires an application that implements that behavior.

### Version covered

| Item | Version or identifier |
| --- | --- |
| HotStone release / C ABI | `v0.12.0-beta.3` / ABI `1` |
| Debian binary packages | `0.12.0~beta.3-1` |
| Published release commit | `f43efe20ba0376a6c27be8c705019988f00bd217` |
| Reviewed GitHub `main` commit | `4fc7885f9d6bc974e309c78e261d0b2b9d565622` |

The release ZIPs retain some German directory names. The newer source checkout uses English names. Each chapter uses the paths for the installation it describes. [Project website](https://libsshhs.org/) · [Release files](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3) · [Reviewed source ZIP](https://github.com/libsshhs/libsshHS/archive/4fc7885f9d6bc974e309c78e261d0b2b9d565622.zip)


### Before you start on Enterprise Linux 9

The four Enterprise Linux chapters use the signed **Linux x86-64 SDK** for the selected role. HotStone provides separate ZIPs for the client and the server. Use the distribution's package manager for system libraries and build tools. All examples start with a non-root account in its home directory. Only system-package installation needs administrative privileges.

| Component | Requirement for these examples |
| --- | --- |
| Architecture and loader | `x86_64`, ELF64, glibc 2.34 or compatible, and `libcrypto.so.3`. The distribution package for OpenSSL 3 runtime libraries is `openssl-libs`. |
| Reference server | Use `/usr/bin/python3.12` and `python3.12-cryptography` from a current EL9 AppStream. Python 3.12 entered the RHEL and Oracle Linux 9 series at 9.4. The chapters target the 9.9 userspace. |
| C client | A native C compiler and the client SDK. The compiled exec client runs without Python. |
| Application embedding | Use `include/libsshHS.h` and link to `libsshhs_server` or `libsshhs_client`. Each SDK has its own `lib/` directory. |

**Why the interpreter matters.** The beta listener catches `TimeoutError` while waiting for a connection. With the default Python 3.9, an idle accept raises `socket.timeout` and the listener can exit before a client connects. Python 3.10 made `socket.timeout` an alias of `TimeoutError`. Installing and invoking the versioned interpreter keeps the system `python3` available to distribution tools. [Python socket exceptions](https://docs.python.org/3/library/socket.html#socket.timeout) · [RHEL Python versions](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/installing_and_using_dynamic_programming_languages/assembly_installing-and-using-python_installing-and-using-dynamic-programming-languages) · [Oracle Linux Python versions](https://docs.oracle.com/en/operating-systems/oracle-linux/9/python/python-InstallingPython.html)

## SSH server on Debian 13

### Install the signed Debian packages

Use this path on Debian 13 **amd64**. `hotstone-testserver` installs the listener, its Python dependencies and the `libsshhs-server1` runtime. Use an ordinary account with `sudo` for the package steps. On a minimal machine with a separate root account, enter a root shell with `su -` and omit `sudo` from the package commands. Return to your ordinary login before creating keys or starting the listener. If you have only a root login, create an ordinary account with `adduser hotstone-lab` first.

```sh
. /etc/os-release
printf '%s / %s\n' "$VERSION_CODENAME" "$(dpkg --print-architecture)"
sudo apt-get update
sudo apt-get install ca-certificates curl gpg gpgv openssh-client
```

**Expected platform:** `trixie / amd64`. Before trusting the key, compare its fingerprint with the [project’s release announcement](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3). Run the following block as a unit. A failed check stops the installation of the key.

```sh
(
  set -eu
  key=libsshhs-archive-keyring.gpg
  tmp=$(mktemp)
  trap 'rm -f -- "$tmp"' EXIT
  curl -fsSLo "$tmp" "https://dl.libsshhs.org/debian/$key"
  sha=432c916abff55fffadb4998b232b398ae51b8a160ec937febfd251cc38e4b2b6
  printf '%s  %s\n' "$sha" "$tmp" | sha256sum --check -
  fpr=$(gpg --batch --show-keys --with-colons "$tmp" |
        awk -F: '$1 == "fpr" {print $10; exit}')
  test "$fpr" = 4B87A3AE07CAA79FD1A5AFD6E507539493F54E42
  sudo install -D -m 0644 "$tmp" "/etc/apt/keyrings/$key"
)
```

Check for an existing entry with `grep -Rns 'dl\.libsshhs\.org/debian' /etc/apt/sources.list*`. If the regular `trixie main` entry already uses this keyring, keep it and skip the `tee` block. On a fresh host, create the entry below.

```sh
sudo tee /etc/apt/sources.list.d/libsshhs.sources >/dev/null <<'APT'
Types: deb
URIs: https://dl.libsshhs.org/debian/
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/libsshhs-archive-keyring.gpg
APT
```

Refresh the package index, inspect the candidate and install the pinned listener version.

```sh
sudo apt-get update
apt-cache policy hotstone-testserver
sudo apt-get --no-remove install 'hotstone-testserver=0.12.0~beta.3-1'
dpkg-query -W hotstone-testserver libsshhs-server1
```

Both packages should report `0.12.0~beta.3-1`. If the repository has moved to a newer version, use the [archived Debian packages](#install-from-local-debian-packages). [Publisher’s APT setup](https://libsshhs.org/download.html)

### Configure and start the Debian SSH server

**Terminal A · server.** Work as an ordinary user. Use a fresh private directory for this loopback test. If you have already made this lab, reuse its two keys rather than overwriting them. The unencrypted keys below are for the disposable example. On separate machines the private keys stay with their respective owners.

```sh
umask 077
mkdir -m 700 "$HOME/hotstone-lab"
cd "$HOME/hotstone-lab"
ssh-keygen -q -t ed25519 -N '' -f host_ed25519
ssh-keygen -q -t ed25519 -N '' -f user_ed25519
ssh-keygen -lf host_ed25519.pub -E sha256
hotstone-testserver --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub
```

The listener prints its `Host key SHA256:…` and `Listening on 127.0.0.1 port 2222, user hotstone, command hotstone-test`. Compare the displayed fingerprint with the preceding `ssh-keygen` output. `--host-key` reuses a stable server identity. `--public-key` authorizes the user public key. The account name `hotstone` is built into this example.

**Terminal B · independent client check.** On the same machine and as the same ordinary user, create a known-hosts entry from the public key you just generated. Keep verification enabled.

```sh
cd "$HOME/hotstone-lab"
awk '{print "[127.0.0.1]:2222", $1, $2}' host_ed25519.pub > known_hosts
ssh -F none -p 2222 -i ./user_ed25519 \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
```

**Success.** The client prints `HotStone SSH test OK` and exits with status `0`. Terminal A reports a completed authentication and exits after one successful connection. Restart the same command for the next test. To serve two successful connections per run, add `--completed-connections 2`. Ctrl+C stops a foreground listener.

For remote clients, follow [Connect from a second computer](#connect-from-a-second-computer). For repeated local use, see [Run the listener with systemd](#run-the-listener-with-systemd). To build your own server, see [Embed the server in C++](#embed-the-server-in-c).

## SSH server on Ubuntu and Fedora

### Install the Linux prerequisites

Use the released **Linux x86-64 server SDK**. The project publishes Debian packages for Debian 13. On these other distributions, install the operating-system dependencies with their native package manager and put the verified SDK in your own directory.

```sh
. /etc/os-release
printf '%s\n' "$PRETTY_NAME"
uname -m
getconf GNU_LIBC_VERSION
```

The examples target Ubuntu 24.04 LTS and Fedora 45 on `x86_64`. The released ELF libraries reference glibc symbols through `GLIBC_2.34` and OpenSSL 3’s `libcrypto.so.3`. For another glibc-based distribution, check its architecture, dependencies and loader before deployment. Use only the package block for your distribution. ARM64 and musl-based distributions need separate builds and validation.

#### Ubuntu server prerequisites

```sh
sudo apt-get update
sudo apt-get install ca-certificates curl gpg gpgv unzip openssh-client \
  python3 python3-cryptography libssl3t64
```

After the Ubuntu packages are installed, continue with [Choose the server SDK](#choose-the-server-sdk).

#### Fedora server prerequisites

```sh
sudo dnf install ca-certificates gnupg2 unzip openssh-clients \
  python3 python3-cryptography openssl3-libs
command -v curl >/dev/null || sudo dnf install curl-minimal
```

Fedora 45 ships OpenSSL 4 by default. `openssl3-libs` supplies the `libcrypto.so.3` required by this release. [Fedora OpenSSL 3 compatibility package](https://packages.fedoraproject.org/pkgs/openssl3/openssl3-libs/)

#### Choose the server SDK

```sh
role=server
```

In this same shell, follow [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk). After extraction, the following checks show that Python can import its cryptography module and that the server shared library can be loaded on this machine.

```sh
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
python3 -c 'from cryptography.hazmat.primitives.asymmetric import ed25519'
ldd "$srv/lib/libsshhs_server.so.1"
python3 -c 'import ctypes,sys; ctypes.CDLL(sys.argv[1])' \
  "$srv/lib/libsshhs_server.so.1"
python3 "$srv/beispiel/hotstone-testserver.py" \
  --library "$srv/lib/libsshhs_server.so.1" --help
```

`ldd` should resolve each library to a local path. `--help` lists the listener options. Continue with [Configure and start the Linux SDK server](#configure-and-start-the-linux-sdk-server). [Linux SDK downloads](https://libsshhs.org/download.html) · [Fedora cryptography package](https://packages.fedoraproject.org/pkgs/python-cryptography/python3-cryptography/)

### Verify and unpack a Linux SDK

Use this procedure for any Linux server or client chapter that uses the release SDK. Set `role=server` for the listener or `role=client` for an application making outbound SSH connections. The shell block authenticates one role archive and installs it under your home directory. You can install both roles independently.

The release key fingerprint is `4B87 A3AE 07CA A79F D1A5 AFD6 E507 5394 93F5 4E42`. Confirm it from a trusted source on first use. The digest below checks the exact published keyring bytes. [Release announcement](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3)

```sh
(
  set -eu
  case "${role:-}" in client|server) ;; *) echo 'Set role first'; exit 1;; esac
  umask 077
  v=0.12.0-beta.3
  root="$HOME/.local/opt/hotstone/$v"
  mkdir -p "$root"
  if test -e "$root/$role"; then
    echo "Already installed: $root/$role"; exit 1
  fi
  tmp=$(mktemp -d "$root/.stage.XXXXXX")
  trap 'rm -rf -- "$tmp"' EXIT
  cd "$tmp"
  base="https://github.com/libsshhs/libsshHS/releases/download/v$v"
  zip="libsshhs-$role-$v-linux-x64.zip"
  key=libsshhs-archive-keyring.gpg
  for file in "$key" SDK-SHA256SUMS SDK-SHA256SUMS.sig "$zip"; do
    curl -fsSLo "$file" "$base/$file"
  done
  sha=432c916abff55fffadb4998b232b398ae51b8a160ec937febfd251cc38e4b2b6
  printf '%s  %s\n' "$sha" "$key" | sha256sum --check -
  gpgv --keyring "$PWD/$key" SDK-SHA256SUMS.sig SDK-SHA256SUMS
  awk -v file="$zip" '$2 == file {print}' SDK-SHA256SUMS |
    sha256sum --check --strict -
  unzip -q "$zip" -d extracted
  mv -T extracted "$root/$role"
)
```

**Success.** `gpgv` reports a good signature. The keyring and the selected ZIP report `OK`. The final role directory contains `include/`, `lib/` and `beispiel/`. Keep these release-directory names when copying commands. If the role is already installed, inspect it or choose a separate installation directory for a fresh check.

After the archive check, return to the command following the archive link in your Enterprise Linux role chapter. The [operating-system table](#libsshhs-installation-and-configuration) links to each role. For Ubuntu or Fedora, continue with the [server configuration](#configure-and-start-the-linux-sdk-server) or the [client build](#ssh-client-on-ubuntu-and-fedora).

### Configure and start the Linux SDK server

**Terminal A · server.** The SDK listener is a Python application. Pass the server library explicitly so it loads the version you verified. Run it as an ordinary user. If you have already created the lab in the Debian chapter, reuse the existing keys and skip the first block.

```sh
umask 077
mkdir -m 700 "$HOME/hotstone-lab"
cd "$HOME/hotstone-lab"
ssh-keygen -q -t ed25519 -N '' -f host_ed25519
ssh-keygen -q -t ed25519 -N '' -f user_ed25519
ssh-keygen -lf host_ed25519.pub -E sha256
```

```sh
cd "$HOME/hotstone-lab"
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
python3 "$srv/beispiel/hotstone-testserver.py" \
  --library "$srv/lib/libsshhs_server.so.1" --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub
```

**Terminal B · independent client check.** Verify that Terminal A shows the fingerprint of `host_ed25519.pub`, then run these commands on the same host and as the same user.

```sh
cd "$HOME/hotstone-lab"
awk '{print "[127.0.0.1]:2222", $1, $2}' host_ed25519.pub > known_hosts
ssh -F none -p 2222 -i ./user_ed25519 \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
```

**Success.** The client prints `HotStone SSH test OK`. The server consumes its single successful connection and exits. Restart it to test the HotStone client. For a stable identity across restarts, retain `host_ed25519` under the same service account with file mode `0600`. The client private key belongs to the client.

The SDK’s `beispiel` directory also contains the filesystem helper for SFTP. Keep the example files together when moving this installation. See [Enable read-only SFTP or an interactive terminal](#enable-read-only-sftp-or-an-interactive-terminal) for the corresponding start options.

## SSH server on AlmaLinux 9

**1. Check the system and repositories.** Use an ordinary account with `sudo` access for package installation. Expect `ID=almalinux`, a `9.x` version and `x86_64`. BaseOS (`baseos`) and AppStream (`appstream`) are enabled by default on a standard AlmaLinux installation. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://wiki.almalinux.org/repos/AlmaLinux.html)

```sh
. /etc/os-release
printf 'ID=%s  VERSION_ID=%s  ARCH=%s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
```

**2. Install the listener prerequisites and the signed server SDK.** Check that Python can load the Ed25519 module. `gcc-c++` and `glibc-devel` also prepare the C++ integration check in step 3.

```sh
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  python3.12 python3.12-cryptography gcc-c++ glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
/usr/bin/python3.12 -c 'from cryptography.hazmat.primitives.asymmetric import ed25519'
role=server
```

In the same terminal run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk). After the signature and checksum both succeed, check that `libcrypto.so.3` and `libc.so.6` resolve to system libraries. A `not found` entry must be resolved before starting the listener.

```sh
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
ldd "$srv/lib/libsshhs_server.so.1"
```

**3. Link a server application.** From [Embed the server in C++](#embed-the-server-in-c), run the block that creates `~/hotstone-app/server-check.cpp`. Then compile it against the installed SDK. On success it prints `HotStone server 0.12.0-beta.3, ABI 1`.

```sh
mkdir -p "$srv/bin"
c++ -std=c++17 -Wall -Wextra -I"$srv/include" \
  "$HOME/hotstone-app/server-check.cpp" -L"$srv/lib" \
  '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_server -o "$srv/bin/server-check"
"$srv/bin/server-check"
```

The check allocates and configures a server context. Continue to [configure and start the AlmaLinux listener](#configure-and-start-the-almalinux-9-listener) to accept a real SSH connection.

### Configure and start the AlmaLinux 9 listener

**4. Set up the lab identities.** As the ordinary server account, create a private working directory. Generate each keypair once. On a shared lab machine, reuse the existing pair and verify its ownership. For a remote deployment, generate the user identity on the client and transfer only its public key to the server.

```sh
umask 077
install -d -m 700 "$HOME/hotstone-lab"
cd "$HOME/hotstone-lab"
test -e host_ed25519 || ssh-keygen -q -t ed25519 -N '' -f host_ed25519
test -e user_ed25519 || ssh-keygen -q -t ed25519 -N '' -f user_ed25519
ssh-keygen -lf host_ed25519.pub -E sha256
```

**5. Start the server in terminal A.** The host private key identifies the server. The user's public key authorizes the application account `hotstone`. The explicit Python path is required for this EL9 setup. Expect the host fingerprint and a listening message for port `2222`.

```sh
cd "$HOME/hotstone-lab"
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
/usr/bin/python3.12 "$srv/beispiel/hotstone-testserver.py" \
  --library "$srv/lib/libsshhs_server.so.1" --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub
```

**6. Verify the login from terminal B.** Compare terminal A's fingerprint with step 4. Pin that same public key to the endpoint before connecting.

```sh
cd "$HOME/hotstone-lab"
awk '{print "[127.0.0.1]:2222", $1, $2}' host_ed25519.pub > known_hosts
ssh -F none -p 2222 -i ./user_ed25519 \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful login prints `HotStone SSH test OK` and returns status `0`. The default listener exits after one successful connection. Restart step 5 before testing the [AlmaLinux SSH client](#ssh-client-on-almalinux-9). For an SFTP directory, user service or access from a second computer, use [Server operation](#server-operation).

## SSH server on Red Hat Enterprise Linux 9

**1. Check the system and repositories.** Use an ordinary account with `sudo` access for package installation. Expect `ID=rhel`, a `9.x` version and `x86_64`. On a subscribed RHEL host, look for `rhel-9-for-x86_64-baseos-rpms` and `rhel-9-for-x86_64-appstream-rpms`. Cloud images may expose provider-managed RHUI equivalents. The runtime check used Red Hat UBI 9.9. [Test details](#enterprise-linux-9-compatibility-results). [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.8_release_notes/distribution)

```sh
. /etc/os-release
printf 'ID=%s  VERSION_ID=%s  ARCH=%s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
```

**2. Install the listener prerequisites and the signed server SDK.** Check that Python can load the Ed25519 module. `gcc-c++` and `glibc-devel` also prepare the C++ integration check in step 3.

```sh
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  python3.12 python3.12-cryptography gcc-c++ glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
/usr/bin/python3.12 -c 'from cryptography.hazmat.primitives.asymmetric import ed25519'
role=server
```

In the same terminal run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk). After the signature and checksum both succeed, check that `libcrypto.so.3` and `libc.so.6` resolve to system libraries. A `not found` entry must be resolved before starting the listener.

```sh
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
ldd "$srv/lib/libsshhs_server.so.1"
```

**3. Link a server application.** From [Embed the server in C++](#embed-the-server-in-c), run the block that creates `~/hotstone-app/server-check.cpp`. Then compile it against the installed SDK. On success it prints `HotStone server 0.12.0-beta.3, ABI 1`.

```sh
mkdir -p "$srv/bin"
c++ -std=c++17 -Wall -Wextra -I"$srv/include" \
  "$HOME/hotstone-app/server-check.cpp" -L"$srv/lib" \
  '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_server -o "$srv/bin/server-check"
"$srv/bin/server-check"
```

The check allocates and configures a server context. Continue to [configure and start the RHEL listener](#configure-and-start-the-red-hat-enterprise-linux-9-listener) to accept a real SSH connection.

### Configure and start the Red Hat Enterprise Linux 9 listener

**4. Set up the lab identities.** As the ordinary server account, create a private working directory. Generate each keypair once. On a shared lab machine, reuse the existing pair and verify its ownership. For a remote deployment, generate the user identity on the client and transfer only its public key to the server.

```sh
umask 077
install -d -m 700 "$HOME/hotstone-lab"
cd "$HOME/hotstone-lab"
test -e host_ed25519 || ssh-keygen -q -t ed25519 -N '' -f host_ed25519
test -e user_ed25519 || ssh-keygen -q -t ed25519 -N '' -f user_ed25519
ssh-keygen -lf host_ed25519.pub -E sha256
```

**5. Start the server in terminal A.** The host private key identifies the server. The user's public key authorizes the application account `hotstone`. The explicit Python path is required for this EL9 setup. Expect the host fingerprint and a listening message for port `2222`.

```sh
cd "$HOME/hotstone-lab"
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
/usr/bin/python3.12 "$srv/beispiel/hotstone-testserver.py" \
  --library "$srv/lib/libsshhs_server.so.1" --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub
```

**6. Verify the login from terminal B.** Compare terminal A's fingerprint with step 4. Pin that same public key to the endpoint before connecting.

```sh
cd "$HOME/hotstone-lab"
awk '{print "[127.0.0.1]:2222", $1, $2}' host_ed25519.pub > known_hosts
ssh -F none -p 2222 -i ./user_ed25519 \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful login prints `HotStone SSH test OK` and returns status `0`. The default listener exits after one successful connection. Restart step 5 before testing the [RHEL SSH client](#ssh-client-on-red-hat-enterprise-linux-9). For an SFTP directory, user service or access from a second computer, use [Server operation](#server-operation).

## SSH server on Rocky Linux 9

**1. Check the system and repositories.** Use an ordinary account with `sudo` access for package installation. Expect `ID=rocky`, a `9.x` version and `x86_64`. The Rocky Linux 9 release configuration supplies `baseos` and `appstream`. Both repositories must be available to DNF. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://docs.rockylinux.org/teams/rel_eng/repo/)

```sh
. /etc/os-release
printf 'ID=%s  VERSION_ID=%s  ARCH=%s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
```

**2. Install the listener prerequisites and the signed server SDK.** Check that Python can load the Ed25519 module. `gcc-c++` and `glibc-devel` also prepare the C++ integration check in step 3.

```sh
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  python3.12 python3.12-cryptography gcc-c++ glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
/usr/bin/python3.12 -c 'from cryptography.hazmat.primitives.asymmetric import ed25519'
role=server
```

In the same terminal run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk). After the signature and checksum both succeed, check that `libcrypto.so.3` and `libc.so.6` resolve to system libraries. A `not found` entry must be resolved before starting the listener.

```sh
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
ldd "$srv/lib/libsshhs_server.so.1"
```

**3. Link a server application.** From [Embed the server in C++](#embed-the-server-in-c), run the block that creates `~/hotstone-app/server-check.cpp`. Then compile it against the installed SDK. On success it prints `HotStone server 0.12.0-beta.3, ABI 1`.

```sh
mkdir -p "$srv/bin"
c++ -std=c++17 -Wall -Wextra -I"$srv/include" \
  "$HOME/hotstone-app/server-check.cpp" -L"$srv/lib" \
  '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_server -o "$srv/bin/server-check"
"$srv/bin/server-check"
```

The check allocates and configures a server context. Continue to [configure and start the Rocky Linux listener](#configure-and-start-the-rocky-linux-9-listener) to accept a real SSH connection.

### Configure and start the Rocky Linux 9 listener

**4. Set up the lab identities.** As the ordinary server account, create a private working directory. Generate each keypair once. On a shared lab machine, reuse the existing pair and verify its ownership. For a remote deployment, generate the user identity on the client and transfer only its public key to the server.

```sh
umask 077
install -d -m 700 "$HOME/hotstone-lab"
cd "$HOME/hotstone-lab"
test -e host_ed25519 || ssh-keygen -q -t ed25519 -N '' -f host_ed25519
test -e user_ed25519 || ssh-keygen -q -t ed25519 -N '' -f user_ed25519
ssh-keygen -lf host_ed25519.pub -E sha256
```

**5. Start the server in terminal A.** The host private key identifies the server. The user's public key authorizes the application account `hotstone`. The explicit Python path is required for this EL9 setup. Expect the host fingerprint and a listening message for port `2222`.

```sh
cd "$HOME/hotstone-lab"
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
/usr/bin/python3.12 "$srv/beispiel/hotstone-testserver.py" \
  --library "$srv/lib/libsshhs_server.so.1" --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub
```

**6. Verify the login from terminal B.** Compare terminal A's fingerprint with step 4. Pin that same public key to the endpoint before connecting.

```sh
cd "$HOME/hotstone-lab"
awk '{print "[127.0.0.1]:2222", $1, $2}' host_ed25519.pub > known_hosts
ssh -F none -p 2222 -i ./user_ed25519 \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful login prints `HotStone SSH test OK` and returns status `0`. The default listener exits after one successful connection. Restart step 5 before testing the [Rocky Linux SSH client](#ssh-client-on-rocky-linux-9). For an SFTP directory, user service or access from a second computer, use [Server operation](#server-operation).

## SSH server on Oracle Linux 9

**1. Check the system and repositories.** Use an ordinary account with `sudo` access for package installation. Expect `ID=ol`, a `9.x` version and `x86_64`. Use Oracle Linux 9 BaseOS Latest (`ol9_baseos_latest`) and AppStream (`ol9_appstream`), or their centrally managed equivalents. The [test record](#enterprise-linux-9-compatibility-results) identifies the Oracle packages used. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://yum.oracle.com/oracle-linux-9.html)

```sh
. /etc/os-release
printf 'ID=%s  VERSION_ID=%s  ARCH=%s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
```

**2. Install the listener prerequisites and the signed server SDK.** Check that Python can load the Ed25519 module. `gcc-c++` and `glibc-devel` also prepare the C++ integration check in step 3.

```sh
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  python3.12 python3.12-cryptography gcc-c++ glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
/usr/bin/python3.12 -c 'from cryptography.hazmat.primitives.asymmetric import ed25519'
role=server
```

In the same terminal run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk). After the signature and checksum both succeed, check that `libcrypto.so.3` and `libc.so.6` resolve to system libraries. A `not found` entry must be resolved before starting the listener.

```sh
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
ldd "$srv/lib/libsshhs_server.so.1"
```

**3. Link a server application.** From [Embed the server in C++](#embed-the-server-in-c), run the block that creates `~/hotstone-app/server-check.cpp`. Then compile it against the installed SDK. On success it prints `HotStone server 0.12.0-beta.3, ABI 1`.

```sh
mkdir -p "$srv/bin"
c++ -std=c++17 -Wall -Wextra -I"$srv/include" \
  "$HOME/hotstone-app/server-check.cpp" -L"$srv/lib" \
  '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_server -o "$srv/bin/server-check"
"$srv/bin/server-check"
```

The check allocates and configures a server context. Continue to [configure and start the Oracle Linux listener](#configure-and-start-the-oracle-linux-9-listener) to accept a real SSH connection.

### Configure and start the Oracle Linux 9 listener

**4. Set up the lab identities.** As the ordinary server account, create a private working directory. Generate each keypair once. On a shared lab machine, reuse the existing pair and verify its ownership. For a remote deployment, generate the user identity on the client and transfer only its public key to the server.

```sh
umask 077
install -d -m 700 "$HOME/hotstone-lab"
cd "$HOME/hotstone-lab"
test -e host_ed25519 || ssh-keygen -q -t ed25519 -N '' -f host_ed25519
test -e user_ed25519 || ssh-keygen -q -t ed25519 -N '' -f user_ed25519
ssh-keygen -lf host_ed25519.pub -E sha256
```

**5. Start the server in terminal A.** The host private key identifies the server. The user's public key authorizes the application account `hotstone`. The explicit Python path is required for this EL9 setup. Expect the host fingerprint and a listening message for port `2222`.

```sh
cd "$HOME/hotstone-lab"
srv="$HOME/.local/opt/hotstone/0.12.0-beta.3/server"
/usr/bin/python3.12 "$srv/beispiel/hotstone-testserver.py" \
  --library "$srv/lib/libsshhs_server.so.1" --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub
```

**6. Verify the login from terminal B.** Compare terminal A's fingerprint with step 4. Pin that same public key to the endpoint before connecting.

```sh
cd "$HOME/hotstone-lab"
awk '{print "[127.0.0.1]:2222", $1, $2}' host_ed25519.pub > known_hosts
ssh -F none -p 2222 -i ./user_ed25519 \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful login prints `HotStone SSH test OK` and returns status `0`. The default listener exits after one successful connection. Restart step 5 before testing the [Oracle Linux SSH client](#ssh-client-on-oracle-linux-9). For an SFTP directory, user service or access from a second computer, use [Server operation](#server-operation).

## SSH server on Windows 11 x64

### Install the Windows prerequisites

Use **64-bit Windows 11**, a 64-bit Python interpreter and an ordinary, non-elevated PowerShell window for the listener. The SDK includes the x64 HotStone and OpenSSL DLLs. You need Python to run the reference server. A native application linking the server DLL has no dependency on that Python example.

1. Install 64-bit CPython **3.13** with the Windows Python launcher, and Gpg4win with its GnuPG command-line tools. Reopen PowerShell after installation. [Python for Windows](https://www.python.org/downloads/windows/) · [Gpg4win](https://www.gpg4win.org/download.html)
2. Check that the **OpenSSH Client** optional Windows feature is present. This provides `ssh.exe` and `ssh-keygen.exe` for the acceptance test. If the commands are missing, install *OpenSSH Client* from Windows Optional Features. Administrators can use the single command below in an elevated PowerShell, then return to the ordinary window. [Microsoft OpenSSH setup](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

3. Check the tools and create a private Python environment. If PowerShell cannot find `gpgv.exe`, add the GnuPG installation’s `bin` directory to the current process’s `PATH`, or reopen the terminal after installation. The interpreter check should print `64`.

```powershell
Get-Command py.exe, ssh.exe, ssh-keygen.exe, gpgv.exe
py -3.13 -c "import struct; print(8 * struct.calcsize('P'))"
$Root = Join-Path $env:LOCALAPPDATA 'HotStone'
New-Item -ItemType Directory -Force $Root | Out-Null
py -3.13 -m venv "$Root\venv"
$Py = "$Root\venv\Scripts\python.exe"
& $Py -m pip install --only-binary=:all: cryptography
& $Py -c "from cryptography.hazmat.primitives.asymmetric import ed25519"
```

4. Select the server role and then run [Verify and unpack a Windows SDK](#verify-and-unpack-a-windows-sdk) in the same window.

```powershell
$Role = 'server'
```

After extraction, the reference listener is `server\bin\hotstone-testserver.py` and the library is `server\bin\sshhs_server.dll`. The `bin` directory also contains `libcrypto-3-x64.dll` and `libssl-3-x64.dll`. Leave those files together. The Python listener provides the command-line options used below.

### Verify and unpack a Windows SDK

Set `$Role` to `'server'` or `'client'` in the same PowerShell window. This block downloads the matching Windows x64 ZIP, verifies the project keyring and signature, checks the ZIP against its exact manifest entry, and extracts it into a versioned per-user directory. Compare the key fingerprint with the [release announcement](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3).

```powershell
& {
    $ErrorActionPreference = 'Stop'
    if ($Role -notin @('server', 'client')) { throw 'Set $Role first.' }
    $v = '0.12.0-beta.3'
    $root = Join-Path $env:LOCALAPPDATA "HotStone\$v"
    $dest = Join-Path $root $Role
    if (Test-Path $dest) { throw "Already installed: $dest" }
    New-Item -ItemType Directory -Force $root | Out-Null
    $stage = Join-Path $root ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory $stage | Out-Null
    Push-Location $stage
    try {
        $release = 'https://github.com/libsshhs/libsshHS/releases/download'
        $base = "$release/v$v"
        $zip = "libsshhs-$Role-$v-windows-x64.zip"
        $key = 'libsshhs-archive-keyring.gpg'
        foreach ($f in @($key,'SDK-SHA256SUMS','SDK-SHA256SUMS.sig',$zip)) {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$f" -OutFile $f
        }
        $sha = '432c916abff55fffadb4998b232b398ae51b8a160ec937febfd251cc38e4b2b6'
        if ((Get-FileHash $key -Algorithm SHA256).Hash -ine $sha) {
            throw 'Unexpected signing key.'
        }
        & gpgv.exe --keyring (Join-Path $stage $key) `
            SDK-SHA256SUMS.sig SDK-SHA256SUMS
        if ($LASTEXITCODE -ne 0) { throw 'Invalid SDK manifest signature.' }
        $hashes = @(foreach ($line in Get-Content SDK-SHA256SUMS) {
            $pair = $line -split '\s+', 2
            if ($pair.Count -eq 2 -and $pair[1] -ceq $zip) { $pair[0] }
        })
        if ($hashes.Count -ne 1 -or
            (Get-FileHash $zip -Algorithm SHA256).Hash -ine $hashes[0]) {
            throw 'SDK checksum mismatch or missing manifest entry.'
        }
        Expand-Archive -LiteralPath $zip -DestinationPath extracted
        Move-Item -LiteralPath extracted -Destination $dest
        Write-Output "Verified and installed: $dest"
    } finally {
        Pop-Location
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
```

**Expected result.** A good manifest signature and `Verified and installed` with the selected role directory. Continue with the [Windows server configuration](#configure-and-start-the-windows-ssh-server) or the [Windows client](#ssh-client-on-windows-11-x64).

### Configure and start the Windows SSH server

**Window A · normal PowerShell.** Create the loopback lab under your own profile. Use this block only for a new lab. It restricts access to the new directory to your Windows account. Run each key-generation command interactively and press Enter twice for an empty passphrase on these disposable keys.

```powershell
$Lab = Join-Path $env:USERPROFILE 'hotstone-lab'
if (Test-Path $Lab) { throw 'Choose a new lab or reuse the existing keys.' }
New-Item -ItemType Directory $Lab | Out-Null
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $Lab /inheritance:r /grant:r "*${sid}:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the lab directory.' }
Set-Location $Lab
ssh-keygen.exe -q -t ed25519 -f host_ed25519
ssh-keygen.exe -q -t ed25519 -f user_ed25519
ssh-keygen.exe -lf host_ed25519.pub -E sha256
```

**Start the listener.** This block also works when restarting a previously configured lab. An elevated administrator token is rejected. Compare the fingerprint printed by the server with the preceding `ssh-keygen` output.

```powershell
Set-Location (Join-Path $env:USERPROFILE 'hotstone-lab')
$Root = Join-Path $env:LOCALAPPDATA 'HotStone'
$Py = "$Root\venv\Scripts\python.exe"
$Bin = "$Root\0.12.0-beta.3\server\bin"
& $Py "$Bin\hotstone-testserver.py" --library "$Bin\sshhs_server.dll" `
    --listen 127.0.0.1 --port 2222 --host-key .\host_ed25519 `
    --public-key .\user_ed25519.pub
```

**Window B · verify with OpenSSH.** Write the already trusted host key as ASCII so that Windows PowerShell 5.1 and PowerShell 7 produce a compatible `known_hosts` file.

```powershell
Set-Location (Join-Path $env:USERPROFILE 'hotstone-lab')
$pub = (Get-Content -Raw .\host_ed25519.pub).Trim()
"[127.0.0.1]:2222 $pub" | Set-Content -Encoding ascii .\known_hosts
ssh.exe -F none -p 2222 -i .\user_ed25519 `
    -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes `
    -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none `
    -o StrictHostKeyChecking=yes hotstone@127.0.0.1 hotstone-test
$LASTEXITCODE
```

**Success.** Expect `HotStone SSH test OK` and exit code `0`. The foreground listener exits after this test. Restart it for another client or use Ctrl+C to stop it. The SDK supplies an embeddable DLL and this reference host. A persistent Windows service needs an application implementing the Windows Service Control Manager contract.

## SSH client on Debian 13

### Install the client development package

Use this path when your Debian application initiates an SSH connection. On a new machine, run the key verification, source-file creation and `apt-get update` from [Install the signed Debian packages](#install-the-signed-debian-packages). Skip the server package installation. A prebuilt application that already links ABI 1 needs only `libsshhs-client1`; compiling the client needs `libsshhs-client-dev`.

```sh
v='0.12.0~beta.3-1'
sudo apt-get install build-essential pkg-config
sudo apt-get --no-remove install "libsshhs-client-dev=$v"
pkg-config --modversion libsshhs-client
pkg-config --cflags --libs libsshhs-client
```

### Build the shipped exec client

The pkg-config name uses a hyphen, the linker name uses an underscore and the header spelling is `libsshHS.h`. Place the library flags after the input C file.

```sh
mkdir -p "$HOME/hotstone-app"
src=/usr/share/doc/libsshhs-client-dev/examples/exec.c
cc -std=c11 -O2 -Wall -Wextra $(pkg-config --cflags libsshhs-client) \
  "$src" -o "$HOME/hotstone-app/hotstone-exec" $(pkg-config --libs libsshhs-client)
readelf -d "$HOME/hotstone-app/hotstone-exec" | grep NEEDED
```

The module reports `0.12.0-beta.3`. The executable should list `libsshhs_client.so.1` as a dependency.

### Configure the destination and execute a command

The six arguments are host, port, SSH account, user private key, trusted host public key and command. For the one-machine example, restart the listener from the [Debian server chapter](#configure-and-start-the-debian-ssh-server). In a second terminal run the following command. The sample reads an **unencrypted OpenSSH Ed25519** user private key. The server key is the public `.pub` file obtained over a trusted path.

```sh
cd "$HOME/hotstone-lab"
"$HOME/hotstone-app/hotstone-exec" 127.0.0.1 2222 hotstone \
  ./user_ed25519 ./host_ed25519.pub hotstone-test
printf 'Exit status: %s\n' "$?"
```

**Success.** `HotStone SSH test OK`, followed by exit status `0`. For another server, use its real endpoint and authorized account, a command it allows and its verified Ed25519 host public key. An OpenSSH alias or personal `~/.ssh/config` is not read by this sample. [Complete C example](https://github.com/libsshhs/libsshHS/blob/4fc7885f9d6bc974e309c78e261d0b2b9d565622/client/examples/exec.c)

## SSH client on Ubuntu and Fedora

### Install the client build tools and SDK

Use the Linux x86-64 client SDK to build a standalone client. The executable will look up the client library in a private `lib/` directory next to `bin/`. Use the block for your own distribution.

#### Ubuntu client prerequisites

```sh
sudo apt-get update
sudo apt-get install ca-certificates curl gpgv unzip gcc libc6-dev libssl3t64
```

#### Fedora client prerequisites

```sh
sudo dnf install ca-certificates gnupg2 unzip gcc glibc-devel openssl3-libs
command -v curl >/dev/null || sudo dnf install curl-minimal
```

#### Select the client SDK on either distribution

```sh
role=client
```

Run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk) in this shell. For this role the result is `~/.local/opt/hotstone/0.12.0-beta.3/client/`. The private SDK works with explicit include and library paths.

### Link the client and verify its runtime path

```sh
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
mkdir -p "$sdk/bin"
cc -std=c11 -O2 -Wall -Wextra -I"$sdk/include" "$sdk/beispiel/exec.c" \
  -L"$sdk/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$sdk/bin/hotstone-exec"
ldd "$sdk/bin/hotstone-exec" | grep libsshhs_client
```

The resolved path should point into this SDK. Preserve the relative layout of `bin/` and `lib/` when moving the executable. The published `beispiel/client` is a different program with different arguments.

### Configure and test the Linux client

Start the [Linux SDK server](#configure-and-start-the-linux-sdk-server) again for the local example. In the client terminal, use the test user’s private key and the already verified **host public key**.

```sh
cd "$HOME/hotstone-lab"
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
"$sdk/bin/hotstone-exec" 127.0.0.1 2222 hotstone \
  ./user_ed25519 ./host_ed25519.pub hotstone-test
printf 'Exit status: %s\n' "$?"
```

**Success.** `HotStone SSH test OK` and status `0`. The shipped C example accepts an unencrypted OpenSSH Ed25519 user key. For other endpoints, follow [Connect from a second computer](#connect-from-a-second-computer).

## SSH client on AlmaLinux 9

**1. Install the native tools.** Verify `ID=almalinux`, version `9.x` and `x86_64`. BaseOS (`baseos`) and AppStream (`appstream`) are enabled by default on a standard AlmaLinux installation. The C client uses the system OpenSSL runtime and the SDK's client library. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://wiki.almalinux.org/repos/AlmaLinux.html)

```sh
. /etc/os-release
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  gcc glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
```

**2. Install the client SDK.** Set the role below, then run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk) in this terminal. The verification block checks the signed manifest and the exact client ZIP.

```sh
role=client
```

**3. Link the client application.** Build the release's `exec.c` example. The embedded runpath keeps each executable together with its own SDK when you move `bin/` and `lib/` as a pair.

```sh
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
mkdir -p "$sdk/bin"
cc -std=c11 -O2 -Wall -Wextra -I"$sdk/include" "$sdk/beispiel/exec.c" \
  -L"$sdk/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$sdk/bin/hotstone-exec"
ldd "$sdk/bin/hotstone-exec" | grep libsshhs_client
```

**4. Configure the peer and run a command.** For a local test, start the [AlmaLinux listener](#configure-and-start-the-almalinux-9-listener) and leave it waiting. On the client, supply the destination, port, account, user private key, verified server **public** key and remote command, in that order. This example reads an unencrypted OpenSSH Ed25519 user key. Use a dedicated test identity.

```sh
cd "$HOME/hotstone-lab"
"$sdk/bin/hotstone-exec" 127.0.0.1 2222 hotstone \
  ./user_ed25519 ./host_ed25519.pub hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful connection prints `HotStone SSH test OK` and returns status `0`. For an existing SSH server, substitute its address, port, account and an allowed command. Have its administrator authorize the client's public key and supply the server's Ed25519 public key through a trusted channel. See [Connect from a second computer](#connect-from-a-second-computer) and [Embed the client in C](#embed-the-client-in-c) for key placement and application integration.

**5. Save the settings or open a terminal.** Use [Enterprise Linux client profiles](#enterprise-linux-client-profiles) to keep a reusable connection command or start a HotStone terminal session.

## SSH client on Red Hat Enterprise Linux 9

**1. Install the native tools.** Verify `ID=rhel`, version `9.x` and `x86_64`. On a subscribed RHEL host, look for `rhel-9-for-x86_64-baseos-rpms` and `rhel-9-for-x86_64-appstream-rpms`. Cloud images may expose provider-managed RHUI equivalents. The runtime check used Red Hat UBI 9.9. [Test details](#enterprise-linux-9-compatibility-results). The C client uses the system OpenSSL runtime and the SDK's client library. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.8_release_notes/distribution)

```sh
. /etc/os-release
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  gcc glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
```

**2. Install the client SDK.** Set the role below, then run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk) in this terminal. The verification block checks the signed manifest and the exact client ZIP.

```sh
role=client
```

**3. Link the client application.** Build the release's `exec.c` example. The embedded runpath keeps each executable together with its own SDK when you move `bin/` and `lib/` as a pair.

```sh
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
mkdir -p "$sdk/bin"
cc -std=c11 -O2 -Wall -Wextra -I"$sdk/include" "$sdk/beispiel/exec.c" \
  -L"$sdk/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$sdk/bin/hotstone-exec"
ldd "$sdk/bin/hotstone-exec" | grep libsshhs_client
```

**4. Configure the peer and run a command.** For a local test, start the [RHEL listener](#configure-and-start-the-red-hat-enterprise-linux-9-listener) and leave it waiting. On the client, supply the destination, port, account, user private key, verified server **public** key and remote command, in that order. This example reads an unencrypted OpenSSH Ed25519 user key. Use a dedicated test identity.

```sh
cd "$HOME/hotstone-lab"
"$sdk/bin/hotstone-exec" 127.0.0.1 2222 hotstone \
  ./user_ed25519 ./host_ed25519.pub hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful connection prints `HotStone SSH test OK` and returns status `0`. For an existing SSH server, substitute its address, port, account and an allowed command. Have its administrator authorize the client's public key and supply the server's Ed25519 public key through a trusted channel. See [Connect from a second computer](#connect-from-a-second-computer) and [Embed the client in C](#embed-the-client-in-c) for key placement and application integration.

**5. Save the settings or open a terminal.** Use [Enterprise Linux client profiles](#enterprise-linux-client-profiles) to keep a reusable connection command or start a HotStone terminal session.

## SSH client on Rocky Linux 9

**1. Install the native tools.** Verify `ID=rocky`, version `9.x` and `x86_64`. The Rocky Linux 9 release configuration supplies `baseos` and `appstream`. Both repositories must be available to DNF. The C client uses the system OpenSSL runtime and the SDK's client library. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://docs.rockylinux.org/teams/rel_eng/repo/)

```sh
. /etc/os-release
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  gcc glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
```

**2. Install the client SDK.** Set the role below, then run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk) in this terminal. The verification block checks the signed manifest and the exact client ZIP.

```sh
role=client
```

**3. Link the client application.** Build the release's `exec.c` example. The embedded runpath keeps each executable together with its own SDK when you move `bin/` and `lib/` as a pair.

```sh
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
mkdir -p "$sdk/bin"
cc -std=c11 -O2 -Wall -Wextra -I"$sdk/include" "$sdk/beispiel/exec.c" \
  -L"$sdk/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$sdk/bin/hotstone-exec"
ldd "$sdk/bin/hotstone-exec" | grep libsshhs_client
```

**4. Configure the peer and run a command.** For a local test, start the [Rocky Linux listener](#configure-and-start-the-rocky-linux-9-listener) and leave it waiting. On the client, supply the destination, port, account, user private key, verified server **public** key and remote command, in that order. This example reads an unencrypted OpenSSH Ed25519 user key. Use a dedicated test identity.

```sh
cd "$HOME/hotstone-lab"
"$sdk/bin/hotstone-exec" 127.0.0.1 2222 hotstone \
  ./user_ed25519 ./host_ed25519.pub hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful connection prints `HotStone SSH test OK` and returns status `0`. For an existing SSH server, substitute its address, port, account and an allowed command. Have its administrator authorize the client's public key and supply the server's Ed25519 public key through a trusted channel. See [Connect from a second computer](#connect-from-a-second-computer) and [Embed the client in C](#embed-the-client-in-c) for key placement and application integration.

**5. Save the settings or open a terminal.** Use [Enterprise Linux client profiles](#enterprise-linux-client-profiles) to keep a reusable connection command or start a HotStone terminal session.

## SSH client on Oracle Linux 9

**1. Install the native tools.** Verify `ID=ol`, version `9.x` and `x86_64`. Use Oracle Linux 9 BaseOS Latest (`ol9_baseos_latest`) and AppStream (`ol9_appstream`), or their centrally managed equivalents. The [test record](#enterprise-linux-9-compatibility-results) identifies the Oracle packages used. The C client uses the system OpenSSL runtime and the SDK's client library. [Missing a repository?](#enterprise-linux-9-repository-checks) · [Distribution repositories](https://yum.oracle.com/oracle-linux-9.html)

```sh
. /etc/os-release
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --enabled
sudo dnf install ca-certificates gnupg2 unzip openssh-clients openssl-libs \
  gcc glibc-devel
command -v curl >/dev/null || sudo dnf install curl-minimal
```

**2. Install the client SDK.** Set the role below, then run [Verify and unpack a Linux SDK](#verify-and-unpack-a-linux-sdk) in this terminal. The verification block checks the signed manifest and the exact client ZIP.

```sh
role=client
```

**3. Link the client application.** Build the release's `exec.c` example. The embedded runpath keeps each executable together with its own SDK when you move `bin/` and `lib/` as a pair.

```sh
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
mkdir -p "$sdk/bin"
cc -std=c11 -O2 -Wall -Wextra -I"$sdk/include" "$sdk/beispiel/exec.c" \
  -L"$sdk/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$sdk/bin/hotstone-exec"
ldd "$sdk/bin/hotstone-exec" | grep libsshhs_client
```

**4. Configure the peer and run a command.** For a local test, start the [Oracle Linux listener](#configure-and-start-the-oracle-linux-9-listener) and leave it waiting. On the client, supply the destination, port, account, user private key, verified server **public** key and remote command, in that order. This example reads an unencrypted OpenSSH Ed25519 user key. Use a dedicated test identity.

```sh
cd "$HOME/hotstone-lab"
"$sdk/bin/hotstone-exec" 127.0.0.1 2222 hotstone \
  ./user_ed25519 ./host_ed25519.pub hotstone-test
printf 'Exit status: %s\n' "$?"
```

A successful connection prints `HotStone SSH test OK` and returns status `0`. For an existing SSH server, substitute its address, port, account and an allowed command. Have its administrator authorize the client's public key and supply the server's Ed25519 public key through a trusted channel. See [Connect from a second computer](#connect-from-a-second-computer) and [Embed the client in C](#embed-the-client-in-c) for key placement and application integration.

**5. Save the settings or open a terminal.** Use [Enterprise Linux client profiles](#enterprise-linux-client-profiles) to keep a reusable connection command or start a HotStone terminal session.

## Enterprise Linux client profiles

### Save a connection for repeated use

The C example reads its destination and keys from its arguments. To keep the settings between sessions, save a small launcher in your private lab directory. This profile works on AlmaLinux, RHEL, Rocky and Oracle Linux 9 after completing the corresponding client chapter.

```sh
cd "$HOME/hotstone-lab"
cat > run-client <<'SH'
#!/bin/sh
set -eu
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
keys="$HOME/hotstone-lab"
exec "$sdk/bin/hotstone-exec" 127.0.0.1 2222 hotstone \
  "$keys/user_ed25519" "$keys/host_ed25519.pub" "${1:-hotstone-test}"
SH
chmod 700 run-client
```

Start the reference server, then run `"$HOME/hotstone-lab/run-client"`. Expect `HotStone SSH test OK`. For another host, set its address, port, account and verified host public key in the launcher. Pass an allowed command as one quoted argument. The exit status is the SSH client's exit status.

### Open a terminal with the HotStone client

**1. Install the session helper's dependencies** on the client machine. This optional client uses Python to load the same native client library. Keep the companion scripts from the signed client ZIP in `beispiel/`.

```sh
sudo dnf install python3.12 python3.12-cryptography
```

**2. On the server**, rerun step 5 of your server chapter with `--interactive` appended to the listener command. Keep the same host key, user authorization, bind address and port.

**3. In a separate client terminal**, use the trusted server public key and request a terminal. Type `help`, `size`, then `exit`. For an encrypted user identity, add `--ask-passphrase` and enter the passphrase at the prompt.

```sh
cd "$HOME/hotstone-lab"
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
/usr/bin/python3.12 "$sdk/beispiel/hotstone-session.py" \
  --library "$sdk/lib/libsshhs_client.so.1" --user hotstone \
  --identity ./user_ed25519 --host-key ./host_ed25519.pub \
  --port 2222 --pty 127.0.0.1
```

The reference server supplies its own test terminal. To run a fixed command through the same Python client, restart the listener with `--interactive` and replace `--pty` with `--no-pty --exec hotstone-test`. The response should be `HotStone SSH test OK` and exit status `0`.

## SSH client on Windows 11 x64

### Install the Windows client SDK

Use 64-bit Windows 11. Install Gpg4win for SDK verification. For the C client below, install Microsoft Visual Studio Build Tools with **Desktop development with C++**, the x64 MSVC toolset and a Windows SDK. Start an ordinary **Developer PowerShell for Visual Studio** with the x64 target. Check `Get-Command cl.exe` and make sure `$env:VSCMD_ARG_TGT_ARCH` reports `x64`. If it reports `x86`, open the **x64 Native Tools Command Prompt for Visual Studio** and enter `powershell -NoLogo` there. [Microsoft command-line build tools](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line?view=msvc-170)

```powershell
$Role = 'client'
```

Follow [Verify and unpack a Windows SDK](#verify-and-unpack-a-windows-sdk) in that window. The client archive contains `beispiel\exec.c`, `include\libsshHS.h`, `lib\sshhs_client.lib`, and the runtime DLLs in `bin`. The supplied `bin\client.exe` is a different project test program. Build the exec client for the arguments used here.

### Compile and deploy the runtime DLLs

```powershell
$Sdk = Join-Path $env:LOCALAPPDATA 'HotStone\0.12.0-beta.3\client'
$App = Join-Path $env:LOCALAPPDATA 'HotStone\sample-client'
New-Item -ItemType Directory -Force $App | Out-Null
Push-Location $App
try {
    & cl.exe /nologo /std:c11 /O2 /W4 /TC "/I$Sdk\include" `
        "$Sdk\beispiel\exec.c" /Fehotstone-exec.exe /link `
        "/LIBPATH:$Sdk\lib" sshhs_client.lib Ws2_32.lib
    if ($LASTEXITCODE -ne 0) { throw 'MSVC build failed.' }
    foreach ($dll in 'sshhs_client.dll','libcrypto-3-x64.dll','libssl-3-x64.dll') {
        Copy-Item -LiteralPath "$Sdk\bin\$dll" -Destination $App -Force
    }
} finally { Pop-Location }
```

### Configure and test the Windows client

Restart the [Windows reference server](#configure-and-start-the-windows-ssh-server) on the same machine. In the client window, point the executable at the test user key and the trusted server public key. The C example reads an unencrypted Ed25519 user key.

```powershell
$App = Join-Path $env:LOCALAPPDATA 'HotStone\sample-client'
Set-Location (Join-Path $env:USERPROFILE 'hotstone-lab')
& "$App\hotstone-exec.exe" 127.0.0.1 2222 hotstone `
    .\user_ed25519 .\host_ed25519.pub hotstone-test
$LASTEXITCODE
```

**Expected result on Windows.** `HotStone SSH test OK` and exit code `0`. If the loader reports a missing DLL, check the three files beside the executable and the x64 target. See the [verification record](#verification-record) for the scope of the Windows checks in this edition.

### Use the Windows client without a compiler

The Windows client SDK also includes a Python session example that loads the client DLL. Use this alternative when you want to exercise the library before adding it to a native application. Install 64-bit Python and `cryptography` using the [Windows prerequisites](#install-the-windows-prerequisites), then install the verified **client** SDK. A compiler is unnecessary for this path.

#### Start a compatible session profile

For the local demonstration, use the directory and keys from the Windows server chapter. The reference server’s `--interactive` option enables session requests, including the fixed exec command. Run this in normal PowerShell **Window A**.

```powershell
Set-Location (Join-Path $env:USERPROFILE 'hotstone-lab')
$Root = Join-Path $env:LOCALAPPDATA 'HotStone'
$Py = "$Root\venv\Scripts\python.exe"
$Bin = "$Root\0.12.0-beta.3\server\bin"
& $Py "$Bin\hotstone-testserver.py" --library "$Bin\sshhs_server.dll" `
    --listen 127.0.0.1 --port 2222 --host-key .\host_ed25519 `
    --public-key .\user_ed25519.pub --interactive
```

#### Run the client

In **Window B**, issue a command without allocating a terminal. The `--host-key` argument is the verified host **public** key. Keep the helper Python scripts in the `beispiel` directory alongside `hotstone-session.py`.

```powershell
Set-Location (Join-Path $env:USERPROFILE 'hotstone-lab')
$Root = Join-Path $env:LOCALAPPDATA 'HotStone'
$Py = "$Root\venv\Scripts\python.exe"
$Sdk = "$Root\0.12.0-beta.3\client"
& $Py "$Sdk\beispiel\hotstone-session.py" `
    --library "$Sdk\bin\sshhs_client.dll" --user hotstone `
    --identity .\user_ed25519 --host-key .\host_ed25519.pub `
    --port 2222 --no-pty --exec hotstone-test 127.0.0.1
$LASTEXITCODE
```

**Expected result.** The server returns `HotStone SSH test OK` and the client exits with code `0`. If you use an encrypted user identity with this Python example, add `--ask-passphrase` and enter the secret at its prompt. For an interactive terminal, restart the same server and replace `--no-pty --exec hotstone-test` with `--pty`. Type `exit` in the built-in terminal to finish.

## Server operation

### Enable read-only SFTP or an interactive terminal

Choose **one** profile per listener run. Stop the previous foreground listener or user service first. Reuse the host key, user public key and port from your server chapter so the same client pin continues to match.

| Profile | Add to the server command for your platform | Expected behavior |
| --- | --- | --- |
| Fixed exec | No additional profile option | The account can run `hotstone-test` |
| Read-only SFTP | `--sftp-root PATH --sftp-read-only` | The account can list and read from the chosen local directory |
| Interactive test session | `--interactive` | A small terminal accepts `help`, `size`, `exit`. It also accepts the fixed exec command |

**Linux server and test file.** Run as the listener account in `~/hotstone-lab`. On Debian use the command shown. On Ubuntu or Fedora, append the same two SFTP options to the [SDK server command](#configure-and-start-the-linux-sdk-server). On AlmaLinux, RHEL, Rocky or Oracle Linux 9, append them to the `/usr/bin/python3.12` command in step 5 of your server chapter.

```sh
cd "$HOME/hotstone-lab"
mkdir -p sftp-root
printf 'Hello from HotStone\n' > sftp-root/hello.txt
hotstone-testserver --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub \
  --sftp-root "$PWD/sftp-root" --sftp-read-only
```

**Linux client check.** Use the `known_hosts` file created in your server chapter. `cmp` should exit with status `0`.

```sh
cd "$HOME/hotstone-lab"
sftp -F none -P 2222 -i ./user_ed25519 -o IdentitiesOnly=yes \
  -o IdentityAgent=none -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none \
  -b - hotstone@127.0.0.1 <<'SFTP'
get hello.txt downloaded.txt
bye
SFTP
cmp sftp-root/hello.txt downloaded.txt && printf 'Contents match\n'
```

**Windows server.** In your lab, create the directory and file below. Append `--sftp-root .\sftp-root --sftp-read-only` to the [Windows listener command](#configure-and-start-the-windows-ssh-server).

```powershell
New-Item -ItemType Directory -Force .\sftp-root | Out-Null
Set-Content -Encoding ascii .\sftp-root\hello.txt 'Hello from HotStone'
```

**Windows client.** From a second window in the lab, open SFTP. At the `sftp>` prompt, type `get hello.txt downloaded.txt`, then `bye`. Both files should have the same SHA-256 digest.

```powershell
sftp.exe -F none -P 2222 -i .\user_ed25519 -o IdentitiesOnly=yes `
    -o IdentityAgent=none -o StrictHostKeyChecking=yes `
    -o UserKnownHostsFile=./known_hosts -o GlobalKnownHostsFile=none `
    hotstone@127.0.0.1
Get-FileHash .\sftp-root\hello.txt, .\downloaded.txt
```

For an interactive test on any platform, restart the listener with `--interactive`, rerun the OpenSSH connection from the server chapter with `-tt` and omit the trailing `hotstone-test` command. Run `size`, resize your terminal, run `size` again, then `exit`.

### Configure listener settings and account access

Set these options on the listener command line. In a systemd user unit they belong in `ExecStart=`. The Debian launcher and the SDK's Python listener use the same options. An application embedding the library supplies its own settings through the C API.

| Setting | What to choose |
| --- | --- |
| `--listen ADDRESS`, `--port N` | Defaults are `127.0.0.1` and `2222`. Supply a numeric local IPv4 or IPv6 address. This reference program accepts ports 1024 through 65535. A client on another computer needs a reachable address and a pin for that address and port. |
| `--host-key FILE` | Load this server's private OpenSSH Ed25519 key. Without a file, the example generates a fresh identity for the run. Set a stable key path when clients retain pins. For an encrypted host key in a foreground session, add `--ask-passphrase`. |
| `--public-key FILE` | Authorize this Ed25519 **user public key** for the example account `hotstone`. This is a separate keypair from the host identity. Paths are relative to the listener’s working directory unless given as absolute paths. |
| `--completed-connections N` | The default is one successful connection. Set a positive count for a sequence of checks. When the configured completion count is reached the listener shuts down and closes remaining workers. |
| `--sftp-root PATH`, `--sftp-read-only` | Choose the primary account's local directory and restrict it to reading. Grant the operating-system service account the access it needs for that directory. |
| `--sftp-account NAME KEY ROOT ro` | Give another SFTP account its own verified public key and root. Use alongside `--sftp-root` and `--public-key`. The final argument is `ro` for read-only access or `rw` for an explicitly writable account. |

#### Example with two read-only SFTP accounts

Suppose a second client generated its own Ed25519 key and supplied its public key as `reader.pub`. Place that public key in the server's lab directory. On Debian, prepare two directories and start the listener below as the ordinary listener account. The same account flags can be appended to the listener command from any Linux SDK or Windows server chapter.

```sh
cd "$HOME/hotstone-lab"
mkdir -p sftp-root reader-root
printf 'Reader directory\n' > reader-root/reader.txt
hotstone-testserver --listen 127.0.0.1 --port 2222 \
  --host-key ./host_ed25519 --public-key ./user_ed25519.pub \
  --sftp-root ./sftp-root --sftp-read-only \
  --sftp-account reader ./reader.pub ./reader-root ro
```

On the second client, reuse the pinned SFTP command from [Server operation](#server-operation). Change the SSH account to `reader`, pass its own private key with `-i` and select the correct server address. The command `get reader.txt` downloads the file from `reader-root`. A write request should be refused. [Published listener options and implementation](https://github.com/libsshhs/libsshHS/blob/v0.12.0-beta.3/Server%20Bibliothek/beispiel/hotstone-testserver.py)

### Run the listener with systemd

This optional **user service** supervises the beta reference listener on the Linux distributions in this guide. First complete the foreground test under the same user account, then free port `2222`. The listener exits after one successful connection. `Restart=always` starts another instance after two seconds, so allow that interval between tests. Use an application designed for continuous service when your deployment requires uninterrupted connections.

#### Create the unit as the ordinary listener account

```sh
unitdir="$HOME/.config/systemd/user"
mkdir -p "$unitdir"
cat > "$unitdir/hotstone-lab.service" <<'UNIT'
[Unit]
Description=HotStone loopback verification listener

[Service]
Type=exec
WorkingDirectory=%h/hotstone-lab
ExecStart=/usr/bin/hotstone-testserver --listen 127.0.0.1 --port 2222 \
    --host-key host_ed25519 --public-key user_ed25519.pub
NoNewPrivileges=yes
UMask=0077
Restart=always
RestartSec=2s

[Install]
WantedBy=default.target
UNIT
```

**Linux SDK installation.** Add this drop-in before loading the unit. Select the same Python executable that passed the foreground check. Debian APT users can proceed directly to the `systemctl` commands.

```sh
d="$HOME/.config/systemd/user/hotstone-lab.service.d"
mkdir -p "$d"
# Enterprise Linux 9 uses python3.12. Ubuntu and Fedora use python3.
. /etc/os-release
case "$ID" in
  almalinux|rhel|rocky|ol) py=/usr/bin/python3.12 ;;
  *) py=/usr/bin/python3 ;;
esac
sed "s|@PYTHON@|$py|" > "$d/sdk.conf" <<'UNIT'
[Service]
ExecStart=
ExecStart=@PYTHON@ \
    %h/.local/opt/hotstone/0.12.0-beta.3/server/beispiel/hotstone-testserver.py \
    --library %h/.local/opt/hotstone/0.12.0-beta.3/server/lib/libsshhs_server.so.1 \
    --listen 127.0.0.1 --port 2222 \
    --host-key host_ed25519 --public-key user_ed25519.pub
UNIT
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now hotstone-lab.service
systemctl --user status hotstone-lab.service --no-pager
journalctl --user -u hotstone-lab.service -n 25 --no-pager
```

The journal should contain the listening address and host fingerprint. Repeat the pinned OpenSSH test. To stop the service and disable it at subsequent logins, run `systemctl --user disable --now hotstone-lab.service`. A user manager normally starts at login. For boot-time operation after logout, an administrator can enable lingering for the chosen account with `loginctl enable-linger USERNAME`. [systemd services](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) · [loginctl](https://manpages.debian.org/trixie/systemd/loginctl.1.en.html)

### Connect from a second computer

The loopback chapters use one host so the key exchange can be tested locally. To connect two computers, use the same verified SDKs or Debian packages and change the endpoint and key placement. The machines can run different supported operating systems.

| File or setting | Server computer | Client computer |
| --- | --- | --- |
| `host_ed25519` | Generate and retain the private host key here | Store its verified public half as `server_host.pub` |
| `user_ed25519` | Receive only the user’s public key as `client_user.pub` | Generate and retain the private user key here |
| Address and port | Bind to the actual interface address, for example `192.0.2.10`, on port `2222` | Pin that exact host and port and connect to the same endpoint |
| Application account and command | Authorize the public key for the `hotstone` demonstration account | Request `hotstone-test` for that account |

1. Generate each identity on the computer that will use its private key. Exchange the **public** files over an already trusted admin connection, or use a trusted console and removable media. Compare `ssh-keygen -lf server_host.pub -E sha256` on the client with the server’s host fingerprint.
2. Replace `127.0.0.1` in the server’s `--listen` argument with its actual local address and pass `--public-key ./client_user.pub`. `192.0.2.10` below is a documentation address. Use your own address in all commands. For a filtered interface, follow [Allow a remote client through the host firewall](#allow-a-remote-client-through-the-host-firewall).
3. Run the client with the real address, the local user private key and the verified server public key. Use the previously built C client for your platform.

```sh
# Debian client. Run in the directory containing the client identity and pin.
"$HOME/hotstone-app/hotstone-exec" 192.0.2.10 2222 hotstone \
  ./user_ed25519 ./server_host.pub hotstone-test
```

```sh
# Linux SDK client, including AlmaLinux, RHEL, Rocky and Oracle Linux 9.
sdk="$HOME/.local/opt/hotstone/0.12.0-beta.3/client"
"$sdk/bin/hotstone-exec" 192.0.2.10 2222 hotstone \
  ./user_ed25519 ./server_host.pub hotstone-test
```

```powershell
# Windows client. Run in the directory containing the client identity and pin.
$App = Join-Path $env:LOCALAPPDATA 'HotStone\sample-client'
& "$App\hotstone-exec.exe" 192.0.2.10 2222 hotstone `
    .\user_ed25519 .\server_host.pub hotstone-test
```

4. For OpenSSH, create the pin for `[actual-address]:2222` from `server_host.pub` as in the corresponding server chapter. A pin created for `[127.0.0.1]:2222` names a different endpoint. For an existing SSH server, supply its verified Ed25519 host public key and an account and command already authorized there.

**Success.** The remote reference host returns `HotStone SSH test OK`. A host-key mismatch is a reason to compare the endpoint and fingerprints before updating a saved pin.

### Allow a remote client through the host firewall

Use this step when a remote client needs access and the server's existing inbound policy filters the connection. In the examples, `192.0.2.10` is the server and `192.0.2.25` is the authorized client's IPv4 address as seen by the server. Substitute the real addresses. Use the firewall manager already responsible for the interface. A loopback-only installation needs no inbound rule.

#### Debian with nftables

Inspect the active input chain with `sudo nft -a list ruleset`. In the configuration managed for that chain, place the following rule before the rule that rejects new connections. Keep existing management access and rule ordering intact. On a host managed through `/etc/nftables.conf`, validate the edited configuration with `sudo nft -c -f /etc/nftables.conf`, then apply it using the host's normal firewall deployment. [Debian nftables manual](https://manpages.debian.org/trixie/nftables/nft.8.en.html)

```text
ip saddr 192.0.2.25 ip daddr 192.0.2.10 tcp dport 2222 accept
```

#### Ubuntu with an active UFW firewall

```sh
sudo ufw status verbose
sudo ufw allow proto tcp from 192.0.2.25 to 192.0.2.10 port 2222
sudo ufw status numbered
```

To remove the exception later, use the same `ufw` command with `delete` before `allow`. [Ubuntu firewall documentation](https://documentation.ubuntu.com/server/how-to/security/firewalls/)

#### Fedora and Enterprise Linux 9 with firewalld

Find the zone that protects the server interface. Replace `public` below with that zone. Add the rule to the running configuration first. After verifying the remote connection, rerun the final command with `--permanent` to retain the rule across restarts. [firewalld command reference](https://firewalld.org/documentation/man-pages/firewall-cmd.html)

```sh
sudo firewall-cmd --get-active-zones
zone=public
rule='rule family="ipv4" source address="192.0.2.25"'
rule="$rule destination address=\"192.0.2.10\""
rule="$rule port port=\"2222\" protocol=\"tcp\" accept"
sudo firewall-cmd --zone="$zone" --add-rich-rule="$rule"
```

#### Windows 11 with Microsoft Defender Firewall

In an elevated PowerShell, check `Get-NetConnectionProfile`. For an interface using the Private profile, create this scoped inbound rule. Adapt `-Profile` to the intended interface. Run the SSH listener in its ordinary user window. To retire this rule, use `Remove-NetFirewallRule -Name HotStoneLab2222`. [Microsoft firewall rule reference](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps)

```powershell
New-NetFirewallRule -Name HotStoneLab2222 -DisplayName 'HotStone lab 2222' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 2222 `
    -LocalAddress 192.0.2.10 -RemoteAddress 192.0.2.25 -Profile Private
```

## Application integration

### Embed the client in C

On Debian, install `build-essential`, `pkg-config` and the matching `libsshhs-client-dev` package first. The same C ABI is present in the Linux and Windows role SDKs.

The package name and pkg-config module use hyphens (`libsshhs-client`). The shared library uses an underscore (`libsshhs_client.so.1`). The public header is case-sensitive (`libsshHS.h`). Let pkg-config supply the correct include directory and linker flags.

```sh
pkg-config --cflags --libs libsshhs-client
dpkg -L libsshhs-client-dev | grep -E 'libsshHS\.h$|\.pc$|/exec\.c$'
```

Create a small client that checks the loaded ABI, allocates a context, applies the default transport policy and frees the context. This first check needs no network access or keys.

```sh
mkdir -p "$HOME/hotstone-app"
cd "$HOME/hotstone-app"
cat > client-check.c <<'C'
#include <stdio.h>
#include <libsshHS.h>

int main(void) {
    if (libsshHS_client_abi_version() != LIBSSHHS_ABI_VERSION) {
        fputs("HotStone client ABI mismatch\n", stderr);
        return 1;
    }
    libsshHS_client *ctx = libsshHS_client_new();
    if (ctx == NULL) return 2;

    libsshHS_policy policy = {0};
    policy.size = sizeof policy;
    int rc = libsshHS_client_configure(ctx, &policy);
    libsshHS_client_free(ctx);
    if (rc != 0) return 3;
    printf("HotStone client %s, ABI %u\n", libsshHS_client_version(),
           (unsigned)libsshHS_client_abi_version());
    return 0;
}
C
cc -std=c11 -O2 -Wall -Wextra $(pkg-config --cflags libsshhs-client) \
  client-check.c -o client-check $(pkg-config --libs libsshhs-client)
./client-check
```

**Expected output**

```text
HotStone client 0.12.0-beta.3, ABI 1
```

`readelf -d ./client-check | grep NEEDED` should include `libsshhs_client.so.1`. A system installation uses Debian’s multiarch library directory automatically. The [Debian SSH client](#ssh-client-on-debian-13) adds sockets, host verification and public-key authentication. [Public C header](https://github.com/libsshhs/libsshHS/blob/4fc7885f9d6bc974e309c78e261d0b2b9d565622/include/libsshHS.h)

### Embed the server in C++

Use the C ABI directly from C++. The header provides C linkage. A smart pointer with the matching library deleter releases the context on every return path. On Debian run `sudo apt-get install build-essential pkg-config libsshhs-server-dev` after configuring the [signed repository](#install-the-signed-debian-packages). Create this file alongside `client-check.c` from [Embed the client in C](#embed-the-client-in-c) to build both targets.

```sh
mkdir -p "$HOME/hotstone-app"
cd "$HOME/hotstone-app"
cat > server-check.cpp <<'CPP'
#include <cstdio>
#include <memory>
#include <libsshHS.h>

int main() {
    if (libsshHS_server_abi_version() != LIBSSHHS_ABI_VERSION) return 1;
    using Server = std::unique_ptr<libsshHS_server,
                                   decltype(&libsshHS_server_free)>;
    Server ctx(libsshHS_server_new(), &libsshHS_server_free);
    if (!ctx) return 2;
    libsshHS_policy policy{};
    policy.size = sizeof policy;
    if (libsshHS_server_configure(ctx.get(), &policy) != 0) return 3;
    std::printf("HotStone server %s, ABI %u\n", libsshHS_server_version(),
                static_cast<unsigned>(libsshHS_server_abi_version()));
}
CPP
```

For a server-only check, compile with `c++ -std=c++17 server-check.cpp -o server-check $(pkg-config --cflags --libs libsshhs-server)` and run `./server-check`. The CMake example builds both checks as separate targets. In an existing project, add the pkg-config module and link statement for the role your own target uses. For a server-only project, keep the server target and its module. An application that implements both roles can link both imported targets.

```sh
sudo apt-get install cmake
cat > CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.18)
project(hotstone_checks LANGUAGES C CXX)
find_package(PkgConfig REQUIRED)
pkg_check_modules(HSCLIENT REQUIRED IMPORTED_TARGET libsshhs-client)
pkg_check_modules(HSSERVER REQUIRED IMPORTED_TARGET libsshhs-server)
add_executable(client-check client-check.c)
target_compile_features(client-check PRIVATE c_std_11)
target_link_libraries(client-check PRIVATE PkgConfig::HSCLIENT)
add_executable(server-check server-check.cpp)
target_compile_features(server-check PRIVATE cxx_std_17)
target_link_libraries(server-check PRIVATE PkgConfig::HSSERVER)
CMAKE
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/client-check
./build/server-check
```

**Expected result.** The client and server each report `0.12.0-beta.3, ABI 1`. Creating a server context performs no socket I/O. For other platforms, see [Link an application against a role SDK](#link-an-application-against-a-role-sdk). Use the [Debian server instructions](#ssh-server-on-debian-13) for a real connection. [CMake FindPkgConfig](https://cmake.org/cmake/help/latest/module/FindPkgConfig.html)

### Link an application against a role SDK

Use the same source files from [Embed the client in C](#embed-the-client-in-c) and [Embed the server in C++](#embed-the-server-in-c). Save the text between the shell heredoc markers as `client-check.c` and `server-check.cpp` in your application's working directory. Install the verified SDK for each role you intend to build. Each check creates one context and prints the version of the library it actually loaded.

#### Linux x86-64 role SDKs

Install a C and C++ compiler. On Ubuntu run `sudo apt-get install build-essential`. On Fedora, AlmaLinux, RHEL, Rocky or Oracle Linux, run `sudo dnf install gcc gcc-c++ glibc-devel`. Run the following from the directory containing the source files. Each binary is placed in its role SDK's `bin/` directory, where its relative library path continues to work.

```sh
base="$HOME/.local/opt/hotstone/0.12.0-beta.3"
mkdir -p "$base/client/bin" "$base/server/bin"
cc -std=c11 -I"$base/client/include" client-check.c \
  -L"$base/client/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$base/client/bin/client-check"
c++ -std=c++17 -I"$base/server/include" server-check.cpp \
  -L"$base/server/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_server \
  -o "$base/server/bin/server-check"
"$base/client/bin/client-check"
"$base/server/bin/server-check"
```

#### Windows 11 x64

Use the x64 Developer PowerShell from the [Windows client chapter](#ssh-client-on-windows-11-x64). Run the following from the source directory. The import libraries are used at build time. Putting each executable in the corresponding SDK's `bin` directory makes the matching runtime DLLs available when it starts.

```powershell
$Base = Join-Path $env:LOCALAPPDATA 'HotStone\0.12.0-beta.3'
$C = Join-Path $Base 'client'
$S = Join-Path $Base 'server'
& cl.exe /nologo /std:c11 /TC "/I$C\include" client-check.c `
    "/Fe$C\bin\client-check.exe" /link "/LIBPATH:$C\lib" sshhs_client.lib
if ($LASTEXITCODE -ne 0) { throw 'Client build failed.' }
& cl.exe /nologo /std:c++17 /EHsc "/I$S\include" server-check.cpp `
    "/Fe$S\bin\server-check.exe" /link "/LIBPATH:$S\lib" sshhs_server.lib
if ($LASTEXITCODE -ne 0) { throw 'Server build failed.' }
& "$C\bin\client-check.exe"
& "$S\bin\server-check.exe"
```

**Expected result.** The two programs print `HotStone client 0.12.0-beta.3, ABI 1` and `HotStone server 0.12.0-beta.3, ABI 1`. For a real endpoint, the application must also drive sockets, signing and the connection events described in [Drive one SSH connection](#drive-one-ssh-connection).

### Drive one SSH connection

HotStone implements the SSH protocol. Your application opens or accepts the TCP connection, owns the private signer, supplies a verified peer identity and decides which services each account can use. An application currently calling libssh or libssh2 needs a HotStone backend written against `libsshHS.h`. Installing the package alone does not change the SSH implementation that program calls.

#### Configure one context per connection

1. Check the role’s runtime ABI. Create a client or server context and give it one driver at a time.
2. Zero each versioned input struct and set its `size` to `sizeof` that struct. Call the role’s `*_configure` function. Select any optional session or SFTP profile before `*_start`.
3. For a pinned-key client, read the expected host key from your trusted record for this hostname and port. Populate the configuration with **raw 32-byte Ed25519 public keys**. An OpenSSH `.pub` line and its printable fingerprint have different encodings. The complete parsing example is in `exec.c`.

```c
/* Excerpt inside a client function; ctx already has its policy.
   host_pin and user_pub are validated 32-byte buffers. Include <string.h>. */
libsshHS_config cfg = {0};
cfg.size = sizeof cfg;
cfg.user = account;
cfg.command = command;
cfg.host_known = 1;
memcpy(cfg.host_key, host_pin, sizeof cfg.host_key);
memcpy(cfg.user_key, user_pub, sizeof cfg.user_key);
int rc = libsshHS_client_start(ctx, &cfg);
```

4. Check `rc` before entering the loop. Repeatedly call `libsshHS_client_next` or `libsshHS_server_next` and answer each event through the same role’s `*_reply`. Event data is borrowed until reply, stop or free.

| Event | Required application action in the basic exec profile |
| --- | --- |
| `READ` / `WRITE` | Read 1 through `event.length` bytes, or handle EOF. For a write, keep unsent bytes pending until all are delivered, then acknowledge with `NULL, 0` |
| `SIGN` / `TRUST` | Sign the supplied bytes with the correct role key. `TRUST` follows the client’s host signature and pin checks. Acknowledge only after applying local policy |
| `EXEC` / `STDOUT` / `STDERR` | Server replies with a big-endian uint32 exit status and two SSH strings for stdout and stderr (65,536 combined output bytes maximum). Client consumes each indicated stream before acknowledging |
| `DONE` / negative result | Record the exit status in `event.value` for a completed client command, or the specific library error. Close the socket and free the context and signer once |

For the single-command server, set `cfg.host_key` to the server public key, `cfg.user_key` to the authorized user public key, and `cfg.command` to the allowed command. Call `libsshHS_server_start`. Its `SIGN` events use the server’s private host key.

Handle any extra events required by your chosen profile. On server `POLL_INPUT`, report readiness without consuming the byte that a subsequent `READ` needs. Enforce authentication and I/O deadlines in the host, including while waiting for a signer. Use `*_stop` on timeout, cancellation or transport loss. [Event and lifetime contracts](https://github.com/libsshhs/libsshHS/blob/4fc7885f9d6bc974e309c78e261d0b2b9d565622/include/libsshHS.h)

### Configure transport, authentication and permissions

The embedding application supplies transport policy through `libsshHS_policy`. Connection address, port, account mappings, key paths, filesystem roots and session permissions belong to the application. The test listener exposes its own options through `hotstone-testserver --help`. OpenSSH reads `ssh_config` for its client and `sshd_config` for its daemon; neither file configures a HotStone context.

| Setting | Beta.3 behavior and when to change it |
| --- | --- |
| `kex_mask = 0`, `cipher_mask = 0` | Offers supported hybrid ML-KEM/X25519 and sntrup761/X25519 methods plus classic X25519. Ciphers are ChaCha20-Poly1305 and AES-256-GCM |
| `flags = 0` | Requires Strict KEX. For an explicit hybrid-only policy, set `LIBSSHHS_REQUIRE_PQ` before `*_configure`. A peer without a common hybrid exchange will fail negotiation |
| `auth_attempts = 0` | Default limit of 12 authentication requests per server connection. Set a smaller positive value if required by your account policy. The host still enforces a wall-clock deadline |
| `rekey_bytes = 0` | Default and maximum of 1 GiB per direction. Keys also expire after one hour of monotonic time. The event loop must remain active to complete rekeying |
| Private keys and signing | The host can manage its own signer or import a supported OpenSSH Ed25519 key through the role’s `*_key_import`. Pass the passphrase to the API when needed and free the resulting handle with the same role |
| Authentication method | Pinned Ed25519 keys work in the lab. The API also supports Ed25519 certificate flows and supported security-key profiles. Password and keyboard-interactive user authentication are outside this release |

#### Apply a policy change before starting a connection

```c
libsshHS_policy p = {0};
p.size = sizeof p;
p.flags = LIBSSHHS_REQUIRE_PQ;   /* Require hybrid key exchange. */
int rc = libsshHS_client_configure(ctx, &p);
```

Check the return value before starting. Use `libsshHS_client_transport_info_v2` or its server counterpart after key exchange to observe the negotiated KEX, ciphers and `strict` value. Initialize the output struct’s `size`. The supported compatibility flag `LIBSSHHS_ALLOW_NONSTRICT` relaxes Strict KEX and requires AES-GCM for a non-strict connection. Scope any such change to a reviewed peer.

#### Bind services to authenticated accounts

For an embedded server, map the verified account to an allowlist of commands or a dedicated SFTP root. Choose which accounts may request a PTY or forwarding. A host certificate client uses `libsshHS_client_start_host_certificate` with the intended hostname and trusted CA. Its certificate decision and revocation policy must be handled by the application. Deployment also needs a persistent host identity, service account, restart policy and logs for the owning application. The foreground demo exits after its configured success count. [Transport policy implementation](https://github.com/libsshhs/libsshHS/blob/4fc7885f9d6bc974e309c78e261d0b2b9d565622/core/src/profile.rs) · [Project documentation](https://docs.libsshhs.org/)

## Package and source alternatives

### Install from local Debian packages

On a connected preparation machine, install `curl`, `gpgv` and `unzip`. Confirm the project fingerprint from the [release announcement](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3). Download the release manifest, signature and ZIP. Keep the directory layout below because the signed manifest uses relative paths.

```sh
(
  set -eu
  mkdir -p "$HOME/hotstone-downloads"
  cd "$HOME/hotstone-downloads"
  release=https://github.com/libsshhs/libsshHS/releases/download
  base="$release/v0.12.0-beta.3"
  zip=libsshHS-0.12.0-beta.3-Debian-13-amd64.zip
  entry="docs/debian-13-amd64/$zip"
  mkdir -p docs/debian-13-amd64
  key=libsshhs-archive-keyring.gpg
  curl -fsSLo "$key" "$base/$key"
  curl -fsSLo Pakete-SHA256SUMS "$base/Pakete-SHA256SUMS"
  curl -fsSLo Pakete-SHA256SUMS.sig "$base/Pakete-SHA256SUMS.sig"
  curl -fsSLo "$entry" "$base/$zip"
)
```

For a separate target, copy `hotstone-downloads` with its directory structure and key. On the target, run the block below. It checks the transferred key against the release keyring digest before using it. It requires no network connection.

```sh
(
  set -eu
  cd "$HOME/hotstone-downloads"
  key=libsshhs-archive-keyring.gpg
  sha=432c916abff55fffadb4998b232b398ae51b8a160ec937febfd251cc38e4b2b6
  printf '%s  %s\n' "$sha" "$key" | sha256sum --check -
  entry=docs/debian-13-amd64/libsshHS-0.12.0-beta.3-Debian-13-amd64.zip
  gpgv --keyring "$PWD/$key" \
    Pakete-SHA256SUMS.sig Pakete-SHA256SUMS
  awk -v file="$entry" '$2 == file { print }' Pakete-SHA256SUMS |
    sha256sum --check --strict -
  mkdir debs-beta3
  unzip -q "$entry" -d debs-beta3
  cd debs-beta3
  sha256sum --check --strict SHA256SUMS
)
```

**Expected result.** GPG reports a good signature. The ZIP and all seven `.deb` files report `OK`. Use a fresh extraction directory on a repeat run. The transitional packages are optional. For a server-only installation select the server runtime and listener. For a client build select the client runtime and development package.

On the target machine, install the five packages for the worked examples. The `./` prefix tells APT to use the verified local files.

```sh
cd "$HOME/hotstone-downloads/debs-beta3"
v='0.12.0~beta.3-1'
sudo apt-get --no-remove install \
  "./libsshhs-client1_${v}_amd64.deb" \
  "./libsshhs-server1_${v}_amd64.deb" \
  "./libsshhs-client-dev_${v}_amd64.deb" \
  "./libsshhs-server-dev_${v}_amd64.deb" \
  "./hotstone-testserver_${v}_all.deb"
```

For a disconnected target, supply missing Debian dependencies from matching Debian 13 media or an internal mirror. The listener needs `python3` and `python3-cryptography`. Add `-s` to the install command to preview all required packages. [Archived release files](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3)

### Build from source on Debian

Use this path when developing HotStone itself or testing a private library build. For an application consuming the released Debian packages, the `-dev` packages already provide everything required for linking. The following commands build the reviewed `main` commit with Rust 1.100.1, the compiler used for the build check in this guide.

#### Install the build prerequisites and pin the checkout

```sh
sudo apt-get install build-essential pkg-config libssl-dev git ca-certificates
```

If `rustup` is already available, reuse it. On a clean Debian 13 build machine, `sudo apt-get --no-remove install rustup` installs the Debian toolchain manager. Review APT’s dependency plan if a different Rust installation is already in use. Run the following build commands as your normal user.

```sh
rustup toolchain install 1.100.1 --profile minimal
mkdir -p "$HOME/src"
git clone https://github.com/libsshhs/libsshHS.git "$HOME/src/libsshHS"
cd "$HOME/src/libsshHS"
rev=4fc7885f9d6bc974e309c78e261d0b2b9d565622
git switch --detach "$rev"
git rev-parse HEAD
rustup run 1.100.1 cargo build --workspace --release --locked
ls target/release/libsshhs_client.so target/release/libsshhs_server.so
```

Use a new checkout directory. Confirm `git rev-parse HEAD` prints the full SHA above. The first Cargo build needs access to the locked crates. `--locked` preserves the dependency versions in `Cargo.lock`. The public header is `include/libsshHS.h`.

#### Stage the build privately and run a linked program

On Linux, Cargo emits `.so` files whose ELF SONAMEs end in `.so.1`. Provide those runtime filenames and the unversioned build-time links. The example uses its own directory, so installed Debian packages can coexist with it. Run from the checkout root.

```sh
prefix="$HOME/.local/opt/hotstone-4fc7885"
mkdir -p "$prefix/include" "$prefix/lib" "$prefix/bin"
install -m 0644 include/libsshHS.h "$prefix/include/"
for role in client server; do
  name="libsshhs_${role}.so"
  install -m 0755 "target/release/$name" "$prefix/lib/$name.1"
  ln -sfn "$name.1" "$prefix/lib/$name"
done
cc -std=c11 -I"$prefix/include" client/examples/einbetten.c \
  -L"$prefix/lib" '-Wl,-rpath,$ORIGIN/../lib' -lsshhs_client \
  -o "$prefix/bin/client-smoke"
"$prefix/bin/client-smoke"
```

**Expected output.** `P35 client C: OK`. Check `ldd "$prefix/bin/client-smoke"` for the library resolved under your private prefix. This source route stages files explicitly and runs the small client supplied in the source tree. [Reviewed checkout](https://github.com/libsshhs/libsshHS/tree/4fc7885f9d6bc974e309c78e261d0b2b9d565622) · [Debian rustup package](https://packages.debian.org/trixie/rustup)

## Updates and troubleshooting

### Update, roll back or remove an installation

#### Debian APT packages

List the installed roles and review the candidate before applying an update. These sample commands cover a machine with both development packages and the listener. For a single-role system use only its installed package names.

```sh
dpkg-query -W -f='${binary:Package}\t${Version}\n' 'libsshhs-*' hotstone-testserver
sudo apt-get update
apt-cache policy libsshhs-client-dev libsshhs-server-dev hotstone-testserver
apt-get -s --no-remove install --only-upgrade \
  libsshhs-client-dev libsshhs-server-dev hotstone-testserver
```

Apply the same command with `sudo` and without `-s` when the proposed changes are correct. Stop or restart the application that has mapped the old shared library, then rerun the role’s connection test. The transitional packages `libsshhs-client` and `libsshhs-server` support older combined installations. Check the [publisher’s upgrade notes](https://libsshhs.org/download.html) if APT asks about the repository’s default pin priority after upgrading an old `0.8.0-1` setup.

To remove a **server-only** lab, disable the optional user service first, then inspect the simulated removal. Use the actual installed package set if your application also uses a development package.

```sh
apt-get -s remove hotstone-testserver libsshhs-server1
sudo apt-get remove hotstone-testserver libsshhs-server1
```

Remove `libsshhs-client-dev` and `libsshhs-client1` analogously for a client-only machine. Keep any runtime still required by another application. If retiring the repository entirely, move the dedicated `.sources` file aside, check whether any other active source uses its keyring, and run `sudo apt-get update`.

#### Linux and Windows role SDKs

Install a new release into a new version directory, verifying its own key and signed manifest. Rebuild or relink the application as needed. On Linux, check the resolved `.so.1` path. On Windows, deploy the matching x64 DLLs with the executable and stop the process before replacing files. Update the versioned paths in the systemd drop-in or Windows launcher and repeat the pinned connection test.

For rollback, retain the previous **application and libraries** together, switch back to that pair and repeat the login. For Debian use verified local packages of the previous version and simulate the complete downgrade before applying it. SDK removal consists of retiring the chosen role directory and its launchers after stopping its consumers. Host keys, user identities, trust records and SFTP data have a separate lifecycle; preserve them when the endpoint identity is meant to stay the same.

### Troubleshoot by symptom

| Symptom | Check |
| --- | --- |
| Debian APT has no candidate, or rejects the version | Confirm Debian 13 `amd64`, the regular `trixie main` source, a successful `apt-get update` and `apt-cache policy`. Use the release ZIP for an archived version |
| APT reports a signing error, expired index or conflicting `Signed-By` | Check the system clock, the publisher’s signed `InRelease`, duplicate `.list`/`.sources` entries and readable keyring mode `0644`. Restore the verified key or obtain a fresh signed index |
| `libcrypto.so.3` is missing on Linux | Inspect `ldd` on the verified role library. On Fedora 45 install `openssl3-libs`. On Ubuntu 24.04 use `libssl3t64`. On Enterprise Linux 9 use `openssl-libs`. A symlink pointing at OpenSSL 4 has the wrong ABI |
| Header, pkg-config module or ABI 1 library missing | Debian builds need the role’s `-dev` package and runtime. SDK builds need `include/libsshHS.h`, the matching role library and a valid loader path. `readelf -d` shows ELF dependency names |
| Windows reports error 126 or 193 | Confirm the absolute DLL path, companion OpenSSL DLLs, x64 process and x64 SDK. The server script is in `server\bin` on Windows and `server/beispiel` in the Linux SDK |
| Listener rejects the host key or refuses to start | Use the ordinary account that owns the private key. Linux requires a regular private key file with no group/other access. On Windows inspect `icacls .\host_ed25519` for unexpected grants and use a non-elevated terminal |
| EL9 listener prints `timed out` while idle | The beta listener can exit under system Python 3.9. Install `python3.12` and `python3.12-cryptography`, and use `/usr/bin/python3.12` in both the foreground command and the systemd SDK override |
| Connection refused after one successful login | Restart the foreground listener. Check the configured success count, bind address and port. On Linux inspect the optional user service and journal if enabled |
| `UNKNOWN_HOST` (−5), `CHANGED_HOST` (−6) or OpenSSH host-key failure | Compare hostname, port and host public-key fingerprint against a trusted record. Verify planned key rotations before replacing the pin |
| `AUTH` (−7) or private-key import fails | Check user `hotstone`, the matching user public key on the server, and Ed25519 key format. The C exec example reads an unencrypted user key; the Python client can prompt with `--ask-passphrase` |
| `ALGORITHMS` (−4), a refused command or no SFTP | Compare both transport policies. Confirm that the account permits the requested command, PTY or subsystem and that the listener was started with the corresponding profile |

For connection diagnosis retain the exact command, library or package version, peer fingerprint, exit code and relevant listener output. These details distinguish a loader problem, an authentication failure and a rejected application service. [Public API error and event definitions](https://github.com/libsshhs/libsshHS/blob/4fc7885f9d6bc974e309c78e261d0b2b9d565622/include/libsshHS.h)

### Enterprise Linux 9 repository checks

When DNF reports `No match for argument`, first check the installed minor version, CPU architecture and enabled repositories. The Python 3.12 instructions assume an updated 9.x system with a current AppStream. The native C client can be built independently of the Python packages.

```sh
. /etc/os-release
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$(uname -m)"
dnf repolist --all
dnf list --showduplicates python3.12 python3.12-cryptography openssl-libs
```

| Distribution | How to expose the required repositories |
| --- | --- |
| AlmaLinux 9 | On a normal vendor installation use `--enablerepo=baseos,appstream` with the `dnf install` command to enable those configured repositories for that transaction. [AlmaLinux repositories](https://wiki.almalinux.org/repos/AlmaLinux.html) |
| Red Hat Enterprise Linux 9 | On a subscribed host, the BaseOS and AppStream IDs appear below. On RHUI or Satellite-managed hosts use the matching content published for that system. [RHEL content distribution](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.8_release_notes/distribution) |
| Rocky Linux 9 | Use `--enablerepo=baseos,appstream` with `dnf install` if the Rocky repositories are configured but disabled. [Rocky Linux repositories](https://docs.rockylinux.org/teams/rel_eng/repo/) |
| Oracle Linux 9 | Use `--enablerepo=ol9_baseos_latest,ol9_appstream` with `dnf install` on systems configured for Oracle's public yum service. Centrally managed channels must provide the same packages. [Oracle Linux repositories](https://yum.oracle.com/oracle-linux-9.html) |

**RHEL host using Red Hat Subscription Management.** An administrator can enable the two assigned repositories as follows. A managed cloud or Satellite host may use different repository IDs.

```sh
sudo subscription-manager repos \
  --enable=rhel-9-for-x86_64-baseos-rpms \
  --enable=rhel-9-for-x86_64-appstream-rpms
```

After enabling the correct sources, rerun step 1 or 2 of your distribution's role chapter. When the client package list is complete, `cc --version` should succeed. For the listener, verify the exact interpreter and extension together.

```sh
/usr/bin/python3.12 -c 'import sys, cryptography; print(sys.version.split()[0], cryptography.__version__)'
```

If the host is pinned to an earlier minor release, use the update path approved for that host. Keep vendor repositories and system libraries consistent. [RHEL Python versions](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/installing_and_using_dynamic_programming_languages/assembly_installing-and-using-python_installing-and-using-dynamic-programming-languages) · [Oracle Linux Python versions](https://docs.oracle.com/en/operating-systems/oracle-linux/9/python/python-InstallingPython.html)

### Verification record

Checks for this edition were performed on **6 December 2026**. The version identifiers in [Version covered](#version-covered) distinguish the published beta packages from the reviewed source checkout.

| Platform or component | Check performed |
| --- | --- |
| Debian 13.8 · amd64 | Installed the listener and development libraries from the signed APT repository and, separately, from the verified local packages. Built and ran the C and C++ examples. OpenSSH and the compiled HotStone client each ran `hotstone-test`. An SFTP download matched the original file. The interactive test reported a terminal resize and exited normally. |
| Ubuntu 24.04.5 LTS · x86-64 | Used the signed Linux SDKs and distribution-provided runtime in Ubuntu userspace. Built the C exec client and the C and C++ ABI examples. Checked a pinned OpenSSH exec, a HotStone C exec, an SFTP download and the Python session client's fixed command. A second SFTP account could download its file and was denied a write. |
| Fedora Linux 45 · x86-64 | Repeated the Ubuntu connection and file checks in Fedora userspace with the OpenSSL 3 compatibility package, and ran both C/C++ ABI examples. The loader resolved `libcrypto.so.3`. Both SSH clients returned the expected text and exit status. |
| Windows 11 · x64 packages | Verified both Windows ZIPs against the signed SDK manifest. Checked the PE architecture, DLL layout, headers and import libraries. The published C exec example was cross-compiled for Windows x64 and its imports inspected. The server download and extraction procedure ran in PowerShell 7 on Linux. All PowerShell examples passed syntax checks. Native Windows 11 execution, Visual Studio compilation and Windows ACL behavior remain to be tested on a Windows machine. |
| Source build and service configuration | The pinned source built on Debian 13.7 amd64 with Rust 1.100.1 and the locked dependency set. The systemd base unit and Linux SDK override passed static unit verification. Login and boot startup require a running user service manager. Firewall examples are configuration references for the host’s existing policy. |

The [Enterprise Linux 9 compatibility results](#enterprise-linux-9-compatibility-results) cover four additional x86-64 distributions, including the independent OpenSSH server test.

For a local acceptance test, keep the host fingerprint, the resolved library version and the client exit code. The built-in command should print `HotStone SSH test OK` with exit code `0`. For a read-only SFTP check, also compare the contents of the downloaded file with the source file.

#### Project and platform references

- [Official project website](https://libsshhs.org/) · [Package setup and downloads](https://libsshhs.org/download.html) · [API and integration documentation](https://docs.libsshhs.org/)
- [Release v0.12.0-beta.3 and signed assets](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3) · [Reviewed GitHub source tree](https://github.com/libsshhs/libsshHS/tree/4fc7885f9d6bc974e309c78e261d0b2b9d565622)
- [Ubuntu OpenSSL 3 runtime](https://packages.ubuntu.com/noble/libssl3t64) · [Fedora OpenSSL 3 compatibility runtime](https://packages.fedoraproject.org/pkgs/openssl3/openssl3-libs/)
- [Microsoft OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) · [MSVC command-line builds](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line?view=msvc-170) · [Project font licenses](https://libsshhs.org/licenses.html#ofl)

### Enterprise Linux 9 compatibility results

On **6 December 2026**, the unmodified `v0.12.0-beta.3` Linux x86-64 client and server SDKs passed the connection checks below on all four distributions. Each test ran in isolated vendor userspace with the platform's glibc 2.34 and OpenSSL 3.5.9. The host supplied the running Linux kernel.

| System under test | Build tools and reference-server interpreter |
| --- | --- |
| AlmaLinux 9.9 | Installed the prerequisites from AlmaLinux BaseOS and AppStream. Built both roles with GCC/G++ 11.5.0. Ran the listener with the distribution's Python 3.12.16 and `cryptography` 41.0.7. |
| Red Hat Enterprise Linux 9.9 | Ran both roles on Red Hat UBI 9.9. Built the examples with GCC/G++ 11.5.0 in a separate Red Hat UBI development environment. The listener used Red Hat's UBI Python 3.12.12 with `cryptography` 44.0.1 from Project Quay's 3.16.0 image. Checked the subscribed-host DNF package list against Red Hat's package manifest. |
| Rocky Linux 9.9 | Installed the prerequisites from Rocky BaseOS and AppStream. Built both roles with GCC/G++ 11.5.0. Ran the listener with Rocky's Python 3.12.16 and `cryptography` 41.0.7. |
| Oracle Linux 9.9 | Ran on Oracle's 9.9 glibc and OpenSSL. Built with Oracle GCC/G++ 11.4.1 from a signed OL9 package snapshot. Installed Oracle Python 3.12.9 and `cryptography` 41.0.7 with signature checking from OL9.6 installation media. The published commands use the host's current Oracle repositories. An additional run passed with Oracle Python 3.11. |

**Checks passed on each platform**

- Loaded both role libraries and ran the C client and C++ server ABI checks. Both reported `0.12.0-beta.3, ABI 1`.
- Left the reference listener idle, then authenticated with a pinned host key and a separate user key. OpenSSH and the compiled HotStone C client each ran `hotstone-test` and returned the expected text and status `0`. The HotStone client rejected an incorrect host key on all four systems.
- Connected the HotStone C client to a separate Debian OpenSSH `sshd` 10.0p2. It verified the server key, authenticated and returned the exact requested output.
- Downloaded 24,577 bytes through OpenSSH SFTP and compared the contents. A write to the read-only account was denied. The supplied Python client ran a fixed command and opened a terminal using a PTY. `size` reported the requested 80 × 24 cells, and `exit` closed the session normally.

**Scope.** These are runtime and interoperability checks for the named x86-64 userspaces. A booted RHEL host, the Oracle UEK and RHCK kernels, enforcing SELinux, firewall changes, FIPS mode and service startup after boot were outside the test. The vendor package procedures are for the host's normal repositories; the staged runtimes are details of this verification. [Red Hat UBI](https://access.redhat.com/kb/4238681) · [RHEL package manifest](https://docs.redhat.com/en-us/documentation/red_hat_enterprise_linux/9/pdf/package_manifest/Red_Hat_Enterprise_Linux-9-Package_manifest-en-US.pdf) · [Oracle AppStream packages](https://yum.oracle.com/repo/OracleLinux/OL9/appstream/x86_64/) · [Python socket timeout behavior](https://docs.python.org/3/library/socket.html#socket.timeout)

## Persistent SSH login with libsshHS

The HotStone login service runs on Debian 13 amd64 under an existing Linux account. A systemd socket accepts connections on the configured TCP port and starts a worker for each session. Enroll the client's public key, then verify the server's fingerprint before registering a client profile. The HotStone CLI uses libsshHS for interactive shells, remote commands and SFTP on Windows x64 and Linux x86-64.

After registering a profile named `work`, run `hotstone shell work` on Linux or `.\hotstone.cmd shell work` from the extracted Windows client directory. Closing the shell leaves the socket available for further logins. [Account and service configuration](../login/Anleitung.md) · [Library and SDK integration](../login/SDK.md)
