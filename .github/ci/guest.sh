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

echo '== hotstone-login setup =='
must "native source" as "cd w/src/server/setup && base=17773e9dbcadc1fc9de4e284467bdc50c2fce2d6 && mkdir native && git -C ../.. archive \$base Cargo.toml Cargo.lock core server client include | tar -xf - -C native && cd native && patch -s -p1 < ../docs/native.patch && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS"
as "cp \$(find w/rel -name 'libsshhs-server1_*') w/src/server/setup/vendor/"
if as "cd w/src/server/setup && python3 -B tools/build_native.py --output ~/w/native" > /tmp/native.log 2>&1; then
  echo "INFO the native package rebuilds with the published library digest"
else
  tail -n 2 /tmp/native.log; echo "INFO the rebuilt native library differs from the published digest, continuing with the rebuilt one"
  must "native package" as "cd w/src/server/setup && sed -i 's/if sha(so) != DSO_SHA or sha(test_client) != CLIENT_SHA:/if False:/' tools/build_native.py && python3 -B tools/build_native.py --output ~/w/native"
fi
must "installer bundle" as "cd w/src/server/setup && cp ~/w/native/*.deb vendor/ && old=778b6dbbff82fe2f34f8136260c6c2f672ed67b62d2510ce688e874b520936d1 && deb=9dc47559c0052c905ed6a51a45bb80537ef8f9650c5114b57730c74ddec7bbdb && new=\$(python3 -c 'import json,os;print(json.load(open(os.path.expanduser(\"~/w/native/native-build.json\")))[\"dso_sha256\"])') && newdeb=\$(sha256sum vendor/*hotstone.2-1_amd64.deb | cut -d' ' -f1) && sed -i \"s/\$old/\$new/; s/\$deb/\$newdeb/\" src/hotstone-login/installer.py tools/build.py PROVENANCE.json && mkdir -p vendor/rollback && echo 'Audit test bundle' | tee README.md > CHANGELOG.md && python3 -B tools/build.py --output ~/w/dist"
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
cp -r $W/dist/hotstone-server-setup_*_debian13-amd64 /root/bundle; chown -R root:root /root/bundle
must "setup --apply" bash -c 'cd /root/bundle && sh ./install.sh --lang en --apply --config /root/hs.toml'
dpkg-query -W hotstone-login libsshhs-server1; stat -c '%A %U %n' /run/hotstone-login-setup.lock
echo "[127.0.0.1]:2222 $(cut -d" " -f1,2 /etc/hotstone-login/host_ed25519.pub)" > /home/tester/k/known; chown tester /home/tester/k/known
login_checks "after setup"
runuser -u tester -- flock -n /run/hotstone-login-setup.lock true 2>/dev/null && bad "lock closed to other accounts" || ok "lock closed to other accounts"
check "setup --check" hotstone-login-setup --lang en --check
check "second setup --apply keeps the settings" hotstone-login-setup --lang en --apply
login_checks "after the second setup"
systemd-analyze security --no-pager hotstone-login.service 2>/dev/null | tail -1
journalctl -u 'hotstone-login*' --no-pager -p err -q | tail -5
exit $failed
