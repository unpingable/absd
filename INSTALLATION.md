# Install Preview 5 in a disposable virtual machine

Use an x86-64 Linux workstation with KVM access, QEMU, OVMF, a graphical
display and enough free space for a 4 GiB guest disk and 4 GiB guest
memory. The tested hardware arrangement used Q35, UEFI, SATA, VGA, an
xHCI keyboard and an E1000 adapter. This is one example. The installed
boot entry selects processors automatically. To run a low-address Linux
executable under the compatibility supervisor, select **ABSD with one
processor** for that boot. Native applications and DOSBox can use the
ordinary entry.

**Installation destroys data on the selected disk.** Back up valuable
data separately. Attach only a new disposable disk and read-only installer
media. A disk shown without a recognized layout can still hold data.
Keep existing Preview 4 disks separate. This guide covers a fresh install.

## Prepare the guest on the host

Obtain an installer ISO and its trusted SHA-256 from the same release.
Use a new empty directory and put the file there as `installer.iso`.
Replace DIGEST below with the expected 64 hexadecimal characters.
Stop if any command fails. Checking the file against an untrusted digest
does not establish its origin.

```sh
printf '%s  installer.iso\n' DIGEST | sha256sum -c --strict - &&
cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd &&
qemu-img create -f raw disk.raw 4G
```

The following Bash function uses the matching OVMF code and variable
templates from the host. Adjust both paths together if your distribution
places them elsewhere. This example isolates the guest from external
networks and forwards no host port. It allows local work and DHCP.
Keep the function for starting the installed disk again.

```bash
start_absd_guest() {
  qemu-system-x86_64 -accel kvm -machine q35,i8042=off -cpu host \
    -smp 2 -m 4096 -nodefaults -monitor none -device VGA -serial stdio \
    -netdev user,restrict=on,id=lan0 -device e1000,netdev=lan0 \
    -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive if=pflash,format=raw,unit=1,file=vars.fd \
    -device qemu-xhci,id=usb -device usb-kbd,bus=usb.0 \
    -drive if=none,id=d0,file=disk.raw,format=raw \
    -device ide-hd,bus=ide.0,drive=d0,bootindex=1 \
    "$@"
}
start_absd_guest \
  -drive if=none,id=iso,file=installer.iso,format=raw,readonly=on \
  -device usb-storage,bus=usb.0,drive=iso,removable=on,bootindex=0
```

Use the guest window for keyboard input. The host terminal shows
serial diagnostics. The installation observation used automated keyboard
input and display capture on this hardware arrangement. The interactive
launcher above is an example for a workstation.

## At the installer

1. Read the device protection warning. If you require device memory
   limits, use the installer menu option that requires them. Stop if
   your requirements cannot be met.
2. Type `help` to review choices. Check the model, size and any serial
   shown for the target. If the new disk is number 1, type `install 1`.
   Otherwise use its displayed number. Stop if identification is uncertain.
3. Enter a new password twice for the operator account. Use 15 to 128
   printable ASCII characters including a non-space. Esc cancels password entry.
4. At the summary, optionally type `hostname lab-1` or choose your own
   name. Leave automatic DHCP selected for this example. Use `offline`
   if you want no network or follow the prompt for static settings.
5. Read the target and erase summary again. Only when you intend to
   erase that disk, type `yes`. Wait through installation and readback.
   A failure or interruption is not a completed installation. Preserve
   the diagnostic and verify the target again before any fresh attempt.

## Start from disk

Wait for the **ABSD is installed** message and the explicit instruction
to remove the installer and power off. At that point close the installer
VM and wait for QEMU to exit. In the same host directory and Bash shell,
start the guest without removable media.

```bash
start_absd_guest
```

Keep both `vars.fd` and `disk.raw`. Never run two guests on these same
writable files. For later starts define the function again if needed
and invoke it without arguments. Do not repeat disk creation.

Select the normal ABSD entry. Enter the operator password at the local
prompt. Run `release` and `hostname`, then follow the [quickstart](QUICKSTART.md).
Use `shutdown` for ordinary power-off. Closing the window during normal
operation can lose data. See [recovery](OPERATOR.md#recover-a-session).
