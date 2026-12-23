# Negative capability checks for ordinary PC use

This is a separate candidate suite. No change to the historical ports or
installer acceptance criteria. Run `python3 -B -I scripts/test_negcap.py`
on the host and the kernel's named `negcap_shared_usb_without_legacy_input_or_remapping`
test. The host checks decide whether the guest apparatus is ready for review.

For a clean kernel checkout K with `make build` complete, build each
`CASE` in `shared msi no-acpi default second` once with

```sh
python3 -B -I scripts/negcap.py --build "$K" "$CASE" "$OUT/build-$CASE"
```

Verify ISO, extracted configuration, boot and debug hashes before staging
the same revisions under a private path. On an admitted Bob KVM slot after
review, run one case per invocation, against fresh output.

```sh
python3 -B -I scripts/negcap.py "$K" "$CASE" "$OUT/run-$CASE"
```

All cells remove i8042, the NIC, remapper and guest CPU random instructions.
VGA and xHCI are adjacent functions. Only USB supplies keystrokes. The
first three cells exercise explicitly selected device trust. The latter
two require ordinary default discovery, including past an empty controller.
The runner reports their outstanding gaps at launch. Unexpected success
exits with `XPASS` so the expected-gap inventory gets reviewed. Failures
retain their original errors. For ACPI-enabled console cells, the guest's
complete table census must contain neither IVRS nor DMAR. A no-ACPI
result needs the missing RSDP witness. MSI-only needs the actual
MSI route. Check both captured screens for legible command progress.
Neither different pixels nor internal framebuffer readback suffice.

For the [blank disk pilot](NATIVE-INSTALLER.md), add `--negcap` to
`scripts/native_installer.py` with a fresh 3 GiB plan and the persistence
fixture. Both installer and installed boot request the integrated q35
AHCI function explicitly. No served or physical variant. Use the reviewed
plan digest with `scripts/native-installer-e2e.py` as documented there.
Inspect all eight offline commands before a separately admitted execute
run. The runner inserts vm-admit for each guest, uses USB for the installer
CD and leaves only the target on SATA except in the ambiguity control.
The existing 8.2.2 version and trace contract still apply. The two
cold boots demonstrate filesystem persistence and orderly workload end.
Independent evidence is required for final controller stop and physical
durability. The emulated model cannot establish physical write admission.

Preserve raw worker and serial evidence, even on errors. Reject panic,
fault, unexpected refusal, failed workload, uncertain installation,
unconfirmed stop, timeout, skipped observation or contradictory results.
A missing physical, isolation or shutdown witness leaves that claim open.
