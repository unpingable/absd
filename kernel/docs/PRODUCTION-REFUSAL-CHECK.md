# Production disk-refusal deck oracle

The steward's deck calls the offline apparatus checker as:

```sh
sh scripts/check-production-refusal.sh "$opt" "$st" "$P/serial.log" "$dimg" "$dsha"
```

`st` is the QEMU process exit status, not the guest status. The baseline
`dsha` must be the lowercase SHA-256 of the disk before execution. The checker
reads the disk and reports its comparison independently of the refusal
checks, including when the log or exit status fails. Missing disk evidence
or an invalid baseline fails. A reported unchanged hash is only this offline
comparison; it does not prove storage immutability or qualify a device.

For `bsp-refusal-test`, the accepted C1 contract in
[INIT-TEST-SEPARATION.md](INIT-TEST-SEPARATION.md#coreap-negative-triggers-188-c1)
requires status 7, exactly one complete `INIT PROFILE REFUSED startup mode`
record, no `FIXTURE`, no init/authority or successful boot record, and no panic
or kernel fault. Read-only NVMe probing before that refusal is permitted.
The six explicit early-fault options retain the deck's existing expected
messages and device/init/panic ban. Unknown options fail.

Run the offline regression and negative controls without building or booting:

```sh
python3 -I scripts/test-production-refusal.py
```

The seven `scripts/fixtures/production-refusal/*.serial.txt` files are exact
first-party serial logs from merge58, originally under
`archived-runs/merge58-20261114/ev-deck/ev/drefuse-*/serial.log`.
Their filenames preserve the original case tags; `SHA256SUMS` pins their
bytes. BSP was historically `qemu=7 fail`: correcting this apparatus never
changes that verdict. Its historical disk hash was short-circuited and is
unverified. Tests use new small temporary disk files, never a substitute
historical disk. They exercise changed disks, unavailable inputs, invalid
refusals/statuses, fixture/init/panic controls, and the six early-device bans
through the same checker the deck invokes.

This changes apparatus only, based on kernel
`29420af3321675f4fc32080da1efc3a7aff04e6b` and steward decision
`20261114T0400-01a1d571-deck-failures-decisions.md`. It changes no runtime
state, grants or product guarantee. Native confirmation belongs to the next
integrating deck, after independent delta review.
