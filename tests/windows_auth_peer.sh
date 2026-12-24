#!/bin/bash
# Called by windows_client_auth.py as PID 1 in a private mount and PID namespace.
# The Debian image is a lower layer only. All writes, including the test user,
# password and host keys, are confined to a disposable memory-backed upper layer.
set -euo pipefail
export LC_ALL=C
[[ $$ = 1 && $EUID = 0 && ( $# = 1 || ( $# = 2 && $2 = interop ) ) ]]
image=$(realpath -e -- "$1")
[[ $image != / && $image != *[,:]* && -x "$image/usr/sbin/sshd" ]]
grep -q '^VERSION_ID="13"$' "$image/etc/os-release"
work=$(mktemp -d /var/tmp/sshhs-auth.XXXXXXXX)
trap 'umount -l "$work"; rmdir "$work"' EXIT
mount -t tmpfs -o mode=0700,size=64m tmpfs "$work"
mkdir "$work"/{upper,work,root}
root=$work/root
mount -t overlay overlay -o "lowerdir=$image,upperdir=$work/upper,workdir=$work/work" "$root"
mount -t tmpfs -o mode=0755,size=1m tmpfs "$root/dev"
for device in null zero random urandom tty; do
    touch "$root/dev/$device"
    mount --bind "/dev/$device" "$root/dev/$device"
done
mkdir "$root/dev/pts"
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts "$root/dev/pts"
ln -s pts/ptmx "$root/dev/ptmx"
mount --bind /proc "$root/proc"
mount -t tmpfs -o mode=0755,size=4m tmpfs "$root/run"
mkdir "$root/run/sshd"
inside() { chroot "$root" "$@"; }

read -r -t 15 secret
read -r -t 15 public
[[ $secret =~ ^[A-Za-z0-9_-]{32,64}$ && $public =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+$ ]]
inside /usr/sbin/useradd -m -s /bin/sh sshhstest
printf 'sshhstest:%s\n' "$secret" | inside /usr/sbin/chpasswd -c SHA512
unset secret
printf '%s\n' "$public" > "$root/run/login.pub"
inside /usr/bin/ssh-keygen -q -t ed25519 -N '' -f /run/host
inside /usr/bin/ssh-keygen -q -t ed25519 -N '' -f /run/ca
inside /usr/bin/ssh-keygen -q -s /run/ca -I loopback -n localhost -h -V -1m:+10m /run/host.pub
# Real pam_unix password conversation. Keep external session services out of the fixture.
cat > "$root/etc/pam.d/sshd" <<'PAM'
auth required pam_unix.so nodelay
account required pam_unix.so
session required pam_unix.so
PAM
printf 'Test server\n' > "$root/run/banner"
read -r pw ki key both sftp < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(5)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
extra=""
if [[ $# = 2 ]]; then
    read -r -t 15 rsa
    read -r -t 15 sk
    [[ $rsa =~ ^ssh-rsa\ [A-Za-z0-9+/=]+$ && $sk =~ ^sk-ecdsa-sha2-nistp256@openssh.com\ [A-Za-z0-9+/=]+$ ]]
    printf '%s\nverify-required %s\n' "$rsa" "$sk" >> "$root/run/login.pub"
    inside /usr/bin/ssh-keygen -q -t rsa -b 3072 -N '' -f /run/rsa
    python3 -I -B tests/windows_echo.py > "$work/echo" &
    echo_pid=$!
    for _ in {1..100}; do
        [[ -s "$work/echo" ]] && break
        kill -0 "$echo_pid"
        sleep .05
    done
    read -r port4 port6 < "$work/echo"
    read -r only256 tunnel < <(python3 - <<'PY'
import socket
s = [socket.socket(), socket.socket()]
for sock in s:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in s))
PY
)
    extra="Port $only256
Port $tunnel
HostKey /run/rsa"
fi
cat > "$root/run/sshd_config" <<EOF
ListenAddress 127.0.0.1
# One disposable loopback peer runs all cancellation and rejection cases.
PerSourcePenalties no
Port $pw
Port $ki
Port $key
Port $both
Port $sftp
$extra
HostKey /run/host
HostCertificate /run/host-cert.pub
PidFile /run/fixture.pid
AllowUsers sshhstest
PermitRootLogin no
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PubkeyAuthentication yes
AuthorizedKeysFile /run/login.pub
Banner /run/banner
DisableForwarding yes
LoginGraceTime 20
Subsystem sftp internal-sftp
Match LocalPort $pw
    AuthenticationMethods password
    ForceCommand /usr/bin/id -un
Match LocalPort $ki
    AuthenticationMethods keyboard-interactive:pam
    ForceCommand /usr/bin/id -un
Match LocalPort $key
    AuthenticationMethods publickey
    ForceCommand /usr/bin/id -un
Match LocalPort $both
    AuthenticationMethods password,keyboard-interactive:pam
    ForceCommand /usr/bin/id -un
Match LocalPort $sftp
    AuthenticationMethods keyboard-interactive:pam password
    ForceCommand internal-sftp -R
EOF
if [[ $# = 2 ]]; then
    cat >> "$root/run/sshd_config" <<EOF
Match LocalPort $only256
    AuthenticationMethods publickey
    PubkeyAcceptedAlgorithms rsa-sha2-256
    ForceCommand /usr/bin/id -un
Match LocalPort $tunnel
    AuthenticationMethods publickey
    DisableForwarding no
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    PermitOpen 127.0.0.1:$port4 localhost:$port4 [::1]:$port6
    ForceCommand /usr/bin/id -un
EOF
fi
inside /usr/sbin/sshd -t -f /run/sshd_config
inside /usr/sbin/sshd -D -e -f /run/sshd_config 2>"$work/peer.log" &
peer=$!
for _ in {1..100}; do
    [[ -s "$root/run/fixture.pid" ]] && break
    kill -0 "$peer" || { cat "$work/peer.log" >&2; exit 1; }
    sleep .05
done
[[ -s "$root/run/fixture.pid" ]]
inside /usr/sbin/sshd -V 2>&1
echo "$pw $ki $key $both $sftp"
cat "$root/run/host.pub" "$root/run/ca.pub"
if [[ $# = 2 ]]; then
    cat "$root/run/rsa.pub"
    echo "$only256 $tunnel $port4 $port6"
fi
read -r -t 180 result || true
if [[ ${result:-} != "pass" ]]; then tail -n 12 "$work/peer.log" >&2; fi
kill "$peer" 2>/dev/null || true
wait "$peer" || true
