#!/bin/sh
# Run the published M2 test drivers against the APT-installed libraries.
# Feed hotstone-0.3.0-linux-x64-livetest.tar.gz on standard input, or another driver
# bundle together with its folder name and SHA-256: debian_livetest.sh NAME SHA256
# The published 0.3.0 drivers exercise the original ABI 1 transport_info layout.
set -eu
if [ "$(id -u)" -eq 0 ]; then
    echo "Bitte als normaler Benutzer ausführen." >&2
    exit 1
fi

bundle=${1:-hotstone-0.3.0-linux-x64}
digest=${2:-c9e1f14499f5771864c657686942b7f08595a67bb3f9fd0c2a2035bcd32eb9a5}
if [ "$#" -ne 0 ] && [ "$#" -ne 2 ]; then
    echo "Aufruf: debian_livetest.sh [NAME SHA256] < Treiberpaket" >&2
    exit 2
fi
umask 077
work=$(mktemp -d "${HOME}/.hotstone-livetest.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work"
cat > drivers.tar.gz
echo "$digest  drivers.tar.gz" | sha256sum -c -
examples=examples
if ! tar -tzf drivers.tar.gz "$bundle/client/$examples/client" >/dev/null 2>&1; then
    examples=beispiel
fi
tar -xzf drivers.tar.gz --strip-components=1 \
    "$bundle/m1_test.py" "$bundle/m2_test.py" "$bundle/m1_sshd.py" \
    "$bundle/client/$examples/client" "$bundle/server/$examples/server"

printf 'Debian %s %s\n' "$(cat /etc/debian_version)" "$(dpkg --print-architecture)"
dpkg-query -W openssh-client openssh-server
dpkg-query -W libsshhs-client1 libsshhs-server1 2>/dev/null || dpkg-query -W libsshhs-client libsshhs-server
unset LD_LIBRARY_PATH LD_PRELOAD
for role in client server; do
    name="libsshhs_${role}.so"
    installed="/usr/lib/x86_64-linux-gnu/$name"
    # Packages named after the ABI install only the soname without their -dev package.
    if [ -r "$installed.1" ]; then
        installed="$installed.1"
    fi
    test -r "$installed"
    mkdir "$role/lib"
    ln -s "$installed" "$role/lib/$name"
    ln -s "$installed" "$role/lib/$name.1"
    loaded=$(ldd "$role/$examples/$role" | awk -v name="$name" '$1 == name || $1 == name ".1" {print $3}')
    if [ -z "$loaded" ] || [ "$(readlink -f "$loaded")" != "$(readlink -f "$installed")" ]; then
        echo "Testtreiber für $role lädt $installed nicht." >&2
        exit 1
    fi
    printf '%s -> %s\n' "$role" "$installed"
done

USER=$(id -un)
LOGNAME=$USER
export USER LOGNAME
python3 m2_test.py --live --bundle .
