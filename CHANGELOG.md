# From Developer Preview 4 to Preview 5

Preview 4's downloadable operator kit started with host-side key
enrollment, a prepared disk and an SSH login under QEMU software
emulation. The Preview 5 candidate starts at the installer and local
console. Keep the old kit and disk together if you need to revisit it.
Transfer personal files separately after making a backup.

## Changes you'll see first

- **First boot.** Choose a whole target disk, set the operator password
  twice, review the computer name and IPv4 settings and confirm the erase.
  The installer checks the written data. Cold-boot from disk and sign
  in locally. The normal entry selects eligible CPUs at boot. A separate
  single-processor entry helps diagnose startup trouble.
- **Access.** You can work without a client key or network. Change the
  local password with `passwd`, check the saved name with `hostname` and
  request SSH key enrollment later with `help ssh`. Review a key's
  fingerprint before confirming. A DHCP lease leaves SSH off.
- **Networking.** The Preview 4 kit included an HTTPS client but lacked
  the corresponding network grant. Guided setup now offers DHCP,
  static IPv4 or offline operation. Inspect policy with
  `config show net-access`. Check the selected link, lease, listener
  and sample age separately. `net host` performs forward lookup and
  `net ping` checks a permitted private on-link IPv4 peer locally.
  The [release asset pipeline](OPERATOR.md#download-a-release-asset)
  checks each host separately and verifies the downloaded bytes against
  your expected digest.

## Changes to everyday work

- **Desktop.** Start MWM from the managed console. Switch between the
  terminal, editor and task list. Hide or move windows or focus one at
  a time. A replacement scene manager keeps attached clients. An old
  request to discard edits is cancelled after recovery.
- **Files.** New installations keep bounded history in Documents. Use
  `versions` to compare a prior copy before restoring it or pin several
  files together. `file` samples unfamiliar input and `fuser` reports
  recorded open leases.
- **Programming.** Preview 4 already compiled C in the guest. This
  installer retains native compilation. Use `man software` to find the
  compiler, edit and rebuild a program, then archive it. The compiler
  accepts separate objects, include paths and definitions. Try `awk`
  for short calculations and stream processing.
- **Packages.** Keep the read-only base separate from personal
  software. Check a supplied native archive, install it by transfer
  digest and select it by artifact ID. You can keep a previous selection
  for rollback. The package tool works locally even without a catalog.
- **Diagnosis.** Inspect processes and retained resources with
  `absd-top`. Follow evidence about a particular process using its boot
  identity and incarnation. `why graphical` reports the last graphical
  outcome in the launching shell.
- **Recovery.** A separate safe-mode entry bypasses profile loading,
  networking and graphics for one authenticated boot. Interrupted
  shutdown may offer local recovery to the last committed files.
  Normal shutdown and another installed boot were exercised.

See [observed results](CAPABILITIES.md) and [remaining limits](LIMITATIONS.md)
for the distinction between installed commands, optional features and
tested workflows.
