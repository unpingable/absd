#!/bin/sh
# The SSH matrix (scripts/ssh-matrix.py): first against the Linux build of
# sshd (the reference), then against sshd on ABSD under QEMU with the host's
# /usr/bin/ssh. Needs a kernel with spawn_image, the NIC, and the fsd boot
# mode (pipe_info) in ABSD_KERNEL_RUN.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
kernel=${ABSD_KERNEL_RUN:?set ABSD_KERNEL_RUN to a disposable kernel checkout}
qemu=${ABSD_QEMU:-qemu-system-x86_64}
work=$root/.ssh-work

. "$root/scripts/inputs.sh"
absd_not_kernel_source "$kernel"
test -f "$kernel/Makefile"
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ]; then
    "$root/scripts/prepare-and-build.sh"
fi
for file in sshd.elf absd-fsd.elf absd-fsd-regenerate.elf sshtest.elf fsd-probe.elf fixture-import.elf \
    commands/absd-sh; do
    test -f "$root/$file"
done
rm -rf "${work:?}"
mkdir -p "$work"
python3 -I "$root/scripts/tests/test_ssh_clean_halt.py"
# sshd's host tests, then the PTY line discipline (absd-terminal, its own
# workspace), authorized_keys parsing (absd-ssh-keys) and the enrollment
# worker's rules (absd-enroll), which are their own packages
# (scripts/tests/test_cargo_test_inventory.py holds this list to ssh/).
(cd "$root/ssh" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$work/linux-target" --bin sshd)
(cd "$root/ssh/terminal" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$work/linux-target")
(cd "$root/ssh" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$work/linux-target" -p absd-ssh-keys -p absd-enroll)
(cd "$root/ssh" && env -u RUSTFLAGS cargo +1.95.0 build --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$work/linux-target" --bin sshd)
python3 -I "$root/scripts/ssh-matrix.py" --target linux \
    --sshd "$work/linux-target/x86_64-unknown-linux-gnu/release/sshd" --work "$work/linux"
# The same Linux matrix with every connection carried by the ABSD-written
# TCP engine (#156 N2; netstack's tcp_bridge, whose counters must show it
# carried every connection): against the smoltcp reference as the client's
# engine, clean and under seeded loss, duplication, reordering and
# corruption, then engine to engine under the same impairment.
(cd "$root/netstack" && env -u RUSTFLAGS cargo +1.95.0 build --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$work/linux-target" -p absd-netstack --example tcp_bridge)
python3 -I "$root/scripts/netstack-ssh-host-loop.py" \
    --sshd "$work/linux-target/x86_64-unknown-linux-gnu/release/sshd" \
    --bridge "$work/linux-target/x86_64-unknown-linux-gnu/release/examples/tcp_bridge" \
    --work "$work/linux-netstack"
python3 -I "$root/scripts/netstack-ssh-host-loop.py" \
    --sshd "$work/linux-target/x86_64-unknown-linux-gnu/release/sshd" \
    --bridge "$work/linux-target/x86_64-unknown-linux-gnu/release/examples/tcp_bridge" \
    --work "$work/linux-netstack-impaired-smoltcp" \
    --loss 10 --duplicate 10 --reorder 20 --corrupt 5
python3 -I "$root/scripts/netstack-ssh-host-loop.py" \
    --sshd "$work/linux-target/x86_64-unknown-linux-gnu/release/sshd" \
    --bridge "$work/linux-target/x86_64-unknown-linux-gnu/release/examples/tcp_bridge" \
    --work "$work/linux-netstack-impaired" --client-engine absd \
    --loss 10 --duplicate 10 --reorder 20 --corrupt 5
"$root/scripts/build-backpressure-witness.sh" "$work/backpressure-apparatus"
python3 -I "$root/scripts/ssh-matrix.py" --target absd --work "$work/absd" \
    --kernel "$kernel" --shell "$root/commands/absd-sh" \
    --backpressure-fixture "$work/backpressure-apparatus/backpressure-witness.elf" \
    --qemu "$qemu -cpu max,vendor=GenuineIntel,+rdrand"
rm -rf "${work:?}"
printf '%s\n' 'ABSD RUST SSH OK'
