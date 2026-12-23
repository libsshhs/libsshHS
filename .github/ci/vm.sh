#!/bin/bash
# Boot a disposable Debian 13 virtual machine and run guest.sh on it. Usage: vm.sh <directory with the guest scripts>
set -euo pipefail
scripts=$1; work=$RUNNER_TEMP/vm; mkdir -p "$work"; cd "$work"
base=https://cloud.debian.org/images/cloud/trixie/latest
image=debian-13-genericcloud-amd64.qcow2
curl -sSfLO "$base/$image"; curl -sSfLO "$base/SHA512SUMS"
grep " $image\$" SHA512SUMS | sha512sum --strict -c -
qemu-img create -q -f qcow2 -F qcow2 -b "$image" disk.qcow2 30G
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
hostname: hs-audit
ssh_authorized_keys: ["$(cat key.pub)"]
EOF
echo 'instance-id: hs-audit' > meta-data
cloud-localds seed.img user-data meta-data
boot() {
  sudo qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 10G -display none -daemonize -pidfile pid -serial file:serial.log \
    -drive file=disk.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2299-:22
}
guest() { ssh -q -F none -p 2299 -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15 debian@127.0.0.1 "$@"; }
wait_up() { for _ in $(seq 60); do guest true 2>/dev/null && return 0; sleep 3; done; tail -30 serial.log; return 1; }
boot; wait_up
tar -C "$scripts" -c . | guest 'mkdir -p ci && tar -x -C ci'
rc=0
guest "sudo env SOURCE=$SOURCE RUST=$RUST REPO=$GITHUB_REPOSITORY bash ci/guest.sh first" || rc=1
if [ $rc = 0 ]; then
  echo '== Reboot =='
  guest 'sudo systemctl reboot' || true
  sleep 15; wait_up
  guest "sudo env SOURCE=$SOURCE RUST=$RUST REPO=$GITHUB_REPOSITORY bash ci/guest.sh second" || rc=1
fi
sudo kill "$(sudo cat pid)" || true
exit $rc
