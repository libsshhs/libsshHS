#!/bin/bash
# Runs as root on the disposable Debian 13 machine. Test accounts, keys and the test version exist only there.
set -uo pipefail; umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
W=/home/tester/w; R=$W/src; failed=0
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; failed=1; }
as() { runuser -l tester -c "umask 022; $1"; }
check() { local n=$1; shift; if "$@" > /tmp/step.log 2>&1; then ok "$n"; else bad "$n"; tail -n 25 /tmp/step.log; fi; }
must() { local n=$1; shift; if "$@" > /tmp/step.log 2>&1; then ok "$n"; else bad "$n"; tail -n 40 /tmp/step.log; exit 1; fi; }
hs() { as "timeout 40 ssh -F none -p 2222 -i ~/k/$1 -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/k/known -o GlobalKnownHostsFile=none $2 alice@127.0.0.1 $3"; }

login_checks() {
  [ "$(hs user -n 'id -un')" = alice ] && ok "$1: command runs as alice" || bad "$1: command runs as alice"
  hs user -tt "'tty; loginctl --no-legend list-sessions'" < /dev/null > /tmp/tty 2>&1; grep -q /dev/pts/ /tmp/tty && grep -q alice /tmp/tty && ok "$1: terminal and logind session" || { bad "$1: terminal and logind session"; cat /tmp/tty; }
  as "head -c 3000000 /dev/urandom > ~/k/blob; printf 'put k/blob up\nget up k/back\n' | sftp -q -F none -P 2222 -i ~/k/user -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/k/known -b - alice@127.0.0.1 && cmp ~/k/blob ~/k/back" > /tmp/sftp 2>&1 && ok "$1: SFTP round trip" || { bad "$1: SFTP round trip"; tail -5 /tmp/sftp; }
  hs user "-n -o KexAlgorithms=mlkem768x25519-sha256" true > /dev/null 2>&1 && ok "$1: ML-KEM key exchange" || bad "$1: ML-KEM key exchange"
  hs other -n true > /tmp/foreign 2>&1 && bad "$1: foreign key rejected" || ok "$1: foreign key rejected"; grep -m1 denied /tmp/foreign
}

if [ "$1" = second ]; then
  systemctl is-active --quiet hotstone-login.service hotstone-login.socket || systemctl is-active --quiet hotstone-login.service && ok "service active after the reboot" || { bad "service active after the reboot"; systemctl --no-pager status 'hotstone-login*' | tail -30; }
  login_checks "after reboot"
  journalctl -b -u 'hotstone-login*' --no-pager -p err | grep -v "No entries" | tail -5
  apt-get remove -qy hotstone-login > /tmp/rm.log 2>&1; echo "removal exit $?"; tail -n 6 /tmp/rm.log
  if ! dpkg -s hotstone-login 2>/dev/null | grep -q '^Status: deinstall\|not-installed'; then
    hotstone-login-setup --lang en --authorize-local-removal; apt-get remove -qy hotstone-login 2>&1 | tail -n 4
  fi
  check "login service purged" apt-get purge -qy hotstone-login
  ss -Hltn 'sport = :2222' | grep -q . && bad "port closed after the removal" || ok "port closed after the removal"
  systemctl is-active --quiet ssh && ok "OpenSSH still active" || bad "OpenSSH still active"
  ls -la /etc/hotstone-login /var/lib/hotstone-login /etc/systemd/system 2>/dev/null | grep -i hotstone
  exit $failed
fi

echo "== $(cat /etc/debian_version) $(uname -r) $(systemctl --version | head -1) =="
must "build tools" bash -c 'apt-get update -q && apt-get install -qy git build-essential pkg-config libssl-dev clang clang-tidy cppcheck python3 python3-cryptography python3-bcrypt rustup unzip zip xz-utils curl patch'
useradd -m -s /bin/bash tester; useradd -m -s /bin/bash alice
must "source and Rust" as "mkdir w && git clone -q https://github.com/$REPO w/src && cd w/src && git checkout -q $SOURCE && rustup toolchain install $RUST --profile minimal && rustup default $RUST"
must "SDK" as "cd w/src && python3 -B tools/m1_build.py"
must "Debian packages" as "cd w/src && python3 -B tools/debian_pakete.py --soname --output ~/w/debs"
must "login packages" as "cd w/src && mkdir -p output/login output/sdk && python3 -B - <<'P'
import sys, tempfile, pathlib
sys.path.insert(0, 'tools')
import package_login
with tempfile.TemporaryDirectory() as work:
    for server in (True, False): package_login.deb(pathlib.Path(work), server, pathlib.Path('output/login').resolve())
P
mkdir -p z/linux-x64/lib && cp server/packages/m5/*/linux-x64/lib/libsshhs_server.so.1 client/packages/m5/*/linux-x64/lib/libsshhs_client.so.1 z/linux-x64/lib && cd z && zip -qr ../output/sdk/libsshHS-0.12.0-beta.4-SDK-standalone.zip linux-x64"

echo '== Library packages: published beta.3, upgrade to beta.4, removal =='
must "published packages" as "cd w && curl -sSfLo rel.zip https://github.com/$REPO/releases/download/v0.12.0-beta.3/libsshHS-0.12.0-beta.3-Debian-13-amd64.zip && echo '8bb1b26c03c517b1166d23dba34b327e56556ba687b962cfb0b50e73d9dc4acb  rel.zip' | sha256sum --strict -c - && unzip -qo rel.zip -d rel"
session() { as "cd w/src && python3 -B tests/debian_package_sessions.py $1 --version $2"; }
installed() { [ "$(dpkg-query -W -f '${Version}\n' 'libsshhs-*' hotstone-testserver | sort -u)" = "$1" ] && dpkg -V libsshhs-client1 libsshhs-server1 hotstone-testserver; }
check "install the published packages" bash -c "apt-get install -qy $(find $W/rel -name '*.deb' | tr '\n' ' ')"
check "published version installed" installed '0.12.0~beta.3-1'
check "upgrade to the new build" bash -c "apt-get install -qy $W/debs/*.deb"
check "new version installed and unchanged" installed '0.12.0~beta.4-1'
check "terminal sessions with the packages" session '~/w/debs' '0.12.0~beta.4-1'
check "downgrade back to the published packages" bash -c "apt-get install -qy --allow-downgrades $(find $W/rel -name '*.deb' | tr '\n' ' ')"
check "purge" bash -c "apt-get purge -qy 'libsshhs-*' hotstone-testserver"
left=$(find / -xdev \( -name 'libsshhs*' -o -name 'hotstone*' \) -not -path "$W/*" -not -path '/home/debian/*' -not -path '/proc/*' 2>/dev/null); [ -z "$left" ] && ok "nothing left behind" || { bad "nothing left behind"; echo "$left"; }

echo '== Per-user login service with the systemd socket =='
check "tests/login_service.py" python3 -B $R/tests/login_service.py --account tester; grep -E '^LOGIN' /tmp/step.log

echo '== hotstone-login: published Preview 12-4, upgrade to 12-5 =='
P=hotstone-server-setup_0.1.0~preview
must "published Preview 12-4" as "cd w && curl -sSfLo p.tgz 'https://docs.libsshhs.org/guides/hotstone/$P.12-4_debian13-amd64.tar.gz' && echo 'b2d8d9e7d3bbbdcdf74561201a7539bc5064cdda8659a68d98a433bf61fe0927  p.tgz' | sha256sum --strict -c - && tar xf p.tgz"
must "Preview 12-5 from source" as "cd w/src/server/setup && python3 -B tools/import_release.py ~/w/p.tgz && python3 -B tools/build.py --output ~/w/dist"
as "cd w/dist && echo 'b63bea9980c8050299de91249c75ccb47c14c348f5679655861af6bef324160f  $P.12-5_debian13-amd64.tar.gz' | sha256sum --strict -c -" && ok "12-5 archive matches the reference digest" || bad "12-5 archive matches the reference digest"
as "mkdir -m 700 k; for n in user other; do ssh-keygen -q -t ed25519 -N '' -f k/\$n; done"
install -d -m 700 -o alice -g alice /home/alice/.ssh; install -m 600 -o alice -g alice /home/tester/k/user.pub /home/alice/.ssh/hotstone_login.pub
cat > /root/hs.toml <<T
[server]
listen_address = "127.0.0.1"
port = 2222
user = "alice"
autostart = true
[authentication]
method = "publickey"
authorized_key_file = "/home/alice/.ssh/hotstone_login.pub"
[client]
terminal = "linux"
[installer]
language = "en"
ssh_policy = "keep-active"
T
cp -r $W/$P.12-4_debian13-amd64 /root/old; cp -r $W/dist/$P.12-5_debian13-amd64 /root/new; chown -R root:root /root/old /root/new
version() { [ "$(dpkg-query -W -f '${Version}' hotstone-login)" = "0.1.0~preview.$1" ] && dpkg -V hotstone-login libsshhs-server1; }
lock_open() { runuser -u tester -- flock -n /run/hotstone-login-setup.lock true 2>/dev/null; }
must "setup of 12-4" bash -c 'cd /root/old && sh ./install.sh --lang en --apply --config /root/hs.toml'
check "12-4 installed" version 12-4
echo "[127.0.0.1]:2222 $(cut -d" " -f1,2 /etc/hotstone-login/host_ed25519.pub)" > /home/tester/k/known; chown tester /home/tester/k/known
login_checks "12-4"
stat -c '%A %U %n' /run/hotstone-login-setup.lock; lock_open && echo "INFO 12-4: another account can take the setup lock"
hs user -n 'sleep 45; echo survived' > /tmp/long 2>&1 & long=$!
sleep 2
apt-get install -qy /root/new/hotstone-login_0.1.0~preview.12-5_amd64.deb > /tmp/apt.log 2>&1 && bad "apt refuses to replace running code" || ok "apt refuses to replace running code"; grep -m1 -o "HotStone: running program code must not be replaced" /tmp/apt.log
check "12-4 still complete" version 12-4
login_checks "after the refused apt upgrade"
check "upgrade to 12-5 with its installer" bash -c 'cd /root/new && sh ./install.sh --lang en --apply'
check "12-5 installed and unchanged" version 12-5
check "service active after the upgrade" systemctl is-active --quiet hotstone-login.service
login_checks "after the upgrade"
wait $long; grep -q survived /tmp/long && echo "INFO an open session survived the upgrade" || echo "INFO an open session ended during the upgrade"
check "setup --check" hotstone-login-setup --lang en --check
check "second --apply keeps the settings" bash -c 'cd /root/new && sh ./install.sh --lang en --apply'
stat -c '%A %U %n' /run/hotstone-login-setup.lock; lock_open && bad "lock closed to other accounts" || ok "lock closed to other accounts"
login_checks "after the second --apply"
as "env -u TERM timeout 40 ssh -tt -F none -p 2222 -i ~/k/user -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/k/known alice@127.0.0.1 tty" < /dev/null 2>&1 | grep -q /dev/pts/ && ok "terminal without TERM" || bad "terminal without TERM"
systemd-analyze security --no-pager hotstone-login.service 2>/dev/null | tail -1
journalctl -u 'hotstone-login*' --no-pager -p err -q | tail -5
exit $failed
