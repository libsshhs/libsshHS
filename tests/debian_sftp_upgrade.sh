#!/bin/sh
# Upgrade the original rc.5 through APT and measure the installed server in the same disposable Debian 13.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
script=$(realpath "$0")
proj=$(dirname "$(dirname "$script")")
if [ "${1-}" != --inside ]; then
    if { [ "$#" -ne 3 ] && { [ "$#" -ne 4 ] || [ "${4-}" != --full ]; }; } || [ "$(id -u)" -ne 0 ]; then
        echo "Usage (as root): $0 DEBIAN_13_ROOTFS NEW_SDK_VERSION OUTPUT_DIRECTORY [--full]" >&2
        exit 2
    fi
    base=$(realpath "$1")
    test "$base" != /
    test -f "$base/var/lib/dpkg/status"
    case "$(cat "$base/etc/debian_version")" in 13.*) ;; *) exit 2 ;; esac
    mkdir -p "$3"
    out=$(realpath "$3")
    scratch=$(mktemp -d)
    trap 'rmdir "$scratch"' EXIT
    unshare --mount --net --pid --fork --kill-child --propagation private \
        /bin/sh "$script" --inside "$base" "$2" "$out" "$scratch" "${4-}"
    exit
fi

test "$$" -eq 1
base=$2
version=$3
out=$4
scratch=$5
mount -t tmpfs -o mode=0700,size=512m tmpfs "$scratch"
tree=$scratch/root
mkdir "$scratch/upper" "$scratch/work" "$tree"
mount -t overlay -o "lowerdir=$base,upperdir=$scratch/upper,workdir=$scratch/work" overlay "$tree"
mount -t tmpfs -o mode=0755,size=1m tmpfs "$tree/dev"
for device in null zero random urandom tty; do
    touch "$tree/dev/$device"
    mount --bind "/dev/$device" "$tree/dev/$device"
done
mount -t proc proc "$tree/proc"
mount -t tmpfs -o mode=1777,size=160m tmpfs "$tree/tmp"
mount -t tmpfs -o mode=0755,size=128m tmpfs "$tree/home"
mount -t tmpfs -o mode=0755,size=4m tmpfs "$tree/run"
mkdir "$tree/run/sshd"
ip link set lo up
install -d -o 65534 -g 65534 -m 0700 "$tree/home/qa"
mkdir -p "$tree/tmp/qa/tests" "$tree/tmp/qa/werkzeuge"
for folder in tests werkzeuge; do
    mount --bind "$proj/$folder" "$tree/tmp/qa/$folder"
    mount -o remount,bind,ro "$tree/tmp/qa/$folder"
done

debian() {
    chroot "$tree" /usr/bin/env -i PATH="$PATH" HOME=/root LC_ALL=C DEBIAN_FRONTEND=noninteractive "$@"
}
tester() {
    chroot --userspec="$test_uid:$test_gid" "$tree" /usr/bin/env -i PATH="$PATH" HOME=/home/qa USER="$test_user" LOGNAME="$test_user" LC_ALL=C.UTF-8 "$@"
}
test_user=nobody
test_uid=65534
test_gid=65534
if [ "${6-}" = --full ]; then
    test_user=hsbetaqa
    debian useradd --no-create-home --home-dir /home/qa --shell /bin/sh "$test_user"
    test_uid=$(debian id -u "$test_user")
    test_gid=$(debian id -g "$test_user")
    chown "$test_uid:$test_gid" "$tree/home/qa"
fi
state() {
    debian dpkg-query -W '-f=${Package} ${Version} ${db:Status-Status}\n' "$@"
}
measure() {
    tester python3 -B /tmp/qa/tests/m4_sftp_measure.py --installed --versions "$1" \
        --server-example /usr/bin/hotstone-testserver --mib 4 --repeats 7 --output "/home/qa/$2.json"
    install -m 0644 "$tree/home/qa/$2.json" "$out/$2.json"
}
names='hotstone-testserver libsshhs-client libsshhs-client-dev libsshhs-client1 libsshhs-server libsshhs-server-dev libsshhs-server1'
verified() {
    for name in $names; do
        test "$(state "$name")" = "$name $1 installed"
    done
    state $names
    debian dpkg --audit >"$scratch/audit"
    debian dpkg --verify $names >"$scratch/verify"
    test ! -s "$scratch/audit"
    test ! -s "$scratch/verify"
    debian dpkg-query -S /usr/bin/hotstone-testserver
    debian python3 -I -c 'import ctypes,sys
for role in ("client", "server"):
    lib = ctypes.CDLL("libsshhs_" + role + ".so.1")
    query = getattr(lib, "libsshHS_" + role + "_version")
    query.restype = ctypes.c_char_p
    assert query().decode() == sys.argv[1]
    print(role, query().decode())' "$2"
    debian sha256sum /usr/bin/hotstone-testserver /usr/lib/x86_64-linux-gnu/libsshhs_client.so.1 /usr/lib/x86_64-linux-gnu/libsshhs_server.so.1
}

feed=$tree/tmp/pkgtest
mkdir -p "$feed/new" "$feed/lists/partial" "$feed/empty-parts"
cd "$proj"
newdeb=$(python3 -B -c 'import sys; sys.path.insert(0,"werkzeuge"); from debian_pakete import deb_version; print(deb_version(sys.argv[1]))' "$version")
python3 -B - "$feed" "$version" "$newdeb" <<'PY'
import hashlib, sys, zipfile
from pathlib import Path
sys.path.insert(0, "tests")
from apt_upgrade import extract_feed
from debian_package_sessions import NAMES
feed, version, debversion = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
dist = Path("docs/debian-13-amd64")
old = dist / "libsshHS-0.10.0-rc.5-APT-Upload.zip"
candidate = dist / f"libsshHS-{version}-Debian-13-amd64.zip"
assert hashlib.sha256(old.read_bytes()).hexdigest() == "623e5a6c9c0a2fc6db7f7ca26b37dd02d2bda7273afbad6b58fd0f8b2bbb5297"
extract_feed(old, feed / "before")
with zipfile.ZipFile(candidate) as z:
    expected = {f"{p}_{debversion}_{'all' if p == 'hotstone-testserver' else 'amd64'}.deb" for p in NAMES}
    assert sorted(z.namelist()) == sorted(expected | {"SHA256SUMS"})
    checksums = []
    for name in sorted(expected):
        data = z.read(name)
        checksums.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        (feed / "new" / name).write_bytes(data)
    assert "".join(checksums).encode("ascii") == z.read("SHA256SUMS")
print("Candidate ZIP SHA-256", hashlib.sha256(candidate.read_bytes()).hexdigest(), flush=True)
PY

# Each source is trusted only for its own file URI inside this copy.
(cd "$feed/new" && apt-ftparchive packages .) >"$scratch/packages-index"
install -m 0644 "$scratch/packages-index" "$feed/new/Packages"
(cd "$feed/new" && apt-ftparchive release .) >"$feed/new-release"
install -m 0644 "$feed/new-release" "$feed/new/Release"
mkdir -m 0700 "$scratch/gnupg"
gpg_local() { gpg --no-options --homedir "$scratch/gnupg" --batch --pinentry-mode loopback --passphrase '' "$@"; }
gpg_local --quick-generate-key 'libsshHS local upgrade test <upgrade@tests.invalid>' ed25519 sign 1d
gpg_local --export >"$feed/test-key.gpg"
gpg_local --clearsign --output "$feed/new/InRelease" "$feed/new/Release"
cat >"$tree/etc/apt/apt.conf.d/99libsshhs-qa" <<'APT'
Dir::Etc::sourcelist "/tmp/pkgtest/list";
Dir::Etc::sourceparts "/tmp/pkgtest/empty-parts";
Dir::Etc::preferencesparts "/tmp/pkgtest/empty-parts";
Dir::Etc::preferences "/dev/null";
Dir::State::lists "/tmp/pkgtest/lists";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Dpkg::Use-Pty "0";
APT
echo 'deb [arch=amd64 signed-by=/tmp/pkgtest/before/libsshhs-archive-keyring.gpg] file:/tmp/pkgtest/before trixie main' >"$feed/list"
echo "Debian $(cat "$tree/etc/debian_version"), $(debian dpkg --print-architecture), tester UID $(tester id -u)"
debian ssh -V
debian apt-get update
debian apt-get -y --no-remove install libsshhs-client libsshhs-server hotstone-testserver
verified '0.10.0~rc.5-1' '0.10.0-rc.5'
state >"$scratch/before"
critical='/usr/bin/ssh /usr/sbin/sshd /etc/ssh/ssh_config /etc/ssh/sshd_config'
debian sha256sum $critical >"$scratch/ssh-before"
echo 'Measuring installed rc.5 before upgrade'
measure 0.10.0-rc.5 before

echo 'deb [arch=amd64 signed-by=/tmp/pkgtest/test-key.gpg] file:/tmp/pkgtest/new ./' >"$feed/list"
debian apt-get update
debian dpkg --compare-versions '0.10.0~rc.5-1' lt "$newdeb"
for name in $names; do
    debian apt-cache policy "$name" >"$scratch/policy"
    cat "$scratch/policy"
    grep -Fqx "  Candidate: $newdeb" "$scratch/policy"
done
debian apt-get -s --no-remove upgrade >"$scratch/plan"
awk '$1 == "Inst" {print $2}' "$scratch/plan" | sort >"$scratch/planned"
printf '%s\n' $names | sort >"$scratch/expected"
cmp "$scratch/planned" "$scratch/expected"
debian apt-get -y --no-remove upgrade
verified "$newdeb" "$version"
state >"$scratch/after"
awk 'NR==FNR {name[$1]=1; next} !($1 in name)' "$scratch/expected" "$scratch/before" >"$scratch/other-before"
awk 'NR==FNR {name[$1]=1; next} !($1 in name)' "$scratch/expected" "$scratch/after" >"$scratch/other-after"
cmp "$scratch/other-before" "$scratch/other-after"
debian sha256sum $critical >"$scratch/ssh-after"
cmp "$scratch/ssh-before" "$scratch/ssh-after"
cat "$scratch/ssh-after"
echo 'Measuring the upgraded package in the same Debian system'
if [ "${6-}" = --full ]; then
    tester python3 -B /tmp/qa/tests/m4_sftp_measure.py --installed --versions "$version" \
        --mib 4 --repeats 7 --cancel-repeats 20 --output /home/qa/after.json
    install -m 0644 "$tree/home/qa/after.json" "$out/after.json"
else
    measure "$version" after
fi
tester python3 -B /tmp/qa/tests/sftp_subsystem.py --driver /usr/bin/hotstone-testserver --library /usr/lib/x86_64-linux-gnu/libsshhs_server.so.1
tester python3 -B /tmp/qa/tests/sftp_client.py --driver /usr/share/doc/libsshhs-client-dev/examples/hotstone-sk-client.py --library /usr/lib/x86_64-linux-gnu/libsshhs_client.so.1
echo 'PASS: seven APT upgrades, installed ABI versions, dpkg verification, other packages and OpenSSH, before/after SFTP and both functional roles'
