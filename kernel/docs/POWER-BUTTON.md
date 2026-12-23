# Fixed ACPI power button

On served boots the kernel attempts S5 after an orderly shutdown if the
unique validated FADT describes usable PM1 control ports and the strict
DSDT root walk accepts `_S5`. Add `acpi-poweroff` to allow sleep types
from the tolerant search as well. Neither path interprets AML or runs
`_PTS(5)`. Add `no-poweroff` to disable both S5 and the button, even if
`acpi-poweroff` is present. `halt-on-exit` only disables QEMU debug exit.

The fixed button requires the same S5 admission on a served boot and
remains disabled during DMA containment. A button failure leaves the
shutdown command available. After the device checks pass, serial and
the framebuffer show `It is now safe to switch off the computer.` before
the attempt or manual halt. If the machine stays on, wait for that message.
An incomplete stop gives no permission to remove power.
The serial log may say `Network shutdown could not be confirmed.` after the
storage and input checks pass. The system has blocked new network transfers
to memory. It could not confirm that pending transfers ended. Follow the
usual switch-off advice.

Hardware-reduced ACPI, memory-mapped
or unsupported PM1 blocks, and FADT `PWR_BUTTON=1` control-method devices
refuse the button path. There is no AML interpreter or GPE handler.

The ACPI 6.5 fixed interface uses PM1 status bit 8 (`PWRBTN_STS`, sticky,
write-one-to-clear) and enable bit 8 (`PWRBTN_EN`). The FADT supplies the PM1a
and optional PM1b event blocks. We accept four-byte system-I/O blocks with
16-bit status and enable halves, reject overlapping/ambiguous layouts,
perform the bounded firmware ACPI-enable handshake if needed, clear stale
button status and preserve unrelated enables. The BSP polls sticky status
under the existing scheduler lock; the SCI line is not unmasked or routed.
The scheduler runs several passes per timer tick; PM1 is read on the first
pass of each tick. While the tick does not advance it is read on the first
pass after about 2^24 TSC cycles (a few milliseconds) since the last read,
and on every 64th pass regardless, so a stalled timer cannot hide a press
from a CPU that still runs passes. It can from one that does not: the SCI
is masked and a press wakes nothing. Only the timer (IRQ0) and console
input (IRQ4) end an idle halt, so with the timer stalled and the machine
quiescent a press stays latched in PM1 status until something else causes
a pass (measured: lane idle-poll-fix-20261111). That limit predates the
throttle and is not changed by it.
All-ones (floating/unavailable) register reads refuse arming and cannot
synthesize a runtime press. Only button status is acknowledged. Unrelated fixed events and GPEs cannot
request shutdown through this path.

Arming requires PWRBTN_EN readback in every present PM1 enable half. Hardware
that implements the bit only in PM1a while declaring PM1b is refused. If the
ACPI-enable handshake succeeds but enabling the button later fails, rollback
restores the original event enables and leaves SCI_EN set (ACPI mode).
Firmware no longer handles the button for that boot; rollback does not issue
ACPI_DISABLE or restore firmware button handling.

The first observed enabled button event records:

```
ACPI POWER BUTTON event=fixed request=halt
```

Headless boots retain the ordinary serial delivery of this line. With a
managed local console, routine kernel text stays in retained diagnostics and
routine sshd shutdown request/success messages go to the service journal;
post-startup worker bytes are not forwarded to serial. This is the existing
[managed presentation policy](PROCESS-STARTUP.md#managed-local-operator-terminal),
not evidence that shutdown did not happen. Volatile retention and journal
persistence have their existing bounds; missing serial text proves no outcome.

It also publishes a typed, undamaged kernel log record with source
`acpi.button` and body `fixed-power-button halt`. This is consumed through
sshd's existing read-only Diagnostics grant. Ordinary Console writes are
display-only, streamed kernel lines have INFERRED set, and init's service
append can only assign service sources. An operator cannot manufacture this
record by printing its text. No new grant, syscall or process shutdown right
is added. The record is offered every 250 PIT ticks until the boot ends;
this tolerates a dropped or overwritten offer without treating the bounded
log as a reliable queue.

Another Diagnostics holder can contend the ring's try-lock, and a busy service
can overwrite offers or starve delivery through sshd's 16-records-per-pass
window. Re-offering does not guarantee delivery. The worst case is the honest
unclean stop at the deadline below.

sshd consumes this boot-scoped offer once, before new admission, and invokes
`AbsdSpawner::machine_request(Halt)`, the same method used by authorized
operator `shutdown`. Its existing first-request-wins rule also handles a
simultaneous operator halt/restart. The existing network and local-only
owner loops both consume the event. In the networked case the ordinary
`SSH SHUTDOWN REQUESTED action=halt` marker is emitted once; session close,
sshd exit, fsd commit/stop, init drain and finalization are unchanged. A
button press never calls the FSD finalizer or S5 directly.

The hardware latch never resets during the boot. Repeated presses only
acknowledge subsequent button status; they cannot extend the first press's
90,000-PIT-tick deadline. If the boot is still running then, the kernel
enters the existing terminal emergency presentation before writing
`ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop`,
then takes the existing failed-boot stop (code 1), without
S5 or a new clean/finalization claim. Persistent log loss or unavailable
userspace can therefore end uncleanly. Existing service failure paths and
storage-fence rules remain in force. This bound assumes kernel timer and
scheduler progress; it cannot recover a hung kernel or firmware.
The last-chance cause therefore follows the normal terminal serial drain even
when the managed UI or orderly journal path has ended. This does not forward
arbitrary worker output or change its grants. UART delivery still uses the
bounded transmit/loss policy: failed hardware or a full terminal budget can
lose bytes, and silence must never be interpreted as a clean shutdown.
Native button, SSH, timeout and repeated-press observations remain required;
host routing tests do not establish persistence or physical delivery.

The deadline is about 90 seconds at the existing roughly 1 kHz PIT rate. It
also starts when a press arrives during an operator shutdown already under
way. Existing shutdown bounds add to about 80 seconds: sshd grace and close
10 + 5, post-worker output 10, FSD stop 30, orphan drain 20, and finalize 5.
sshd can also linger for TCP closes for up to 2 seconds. These bounds leave
little margin for delivery and scheduling delays; they are not a guarantee
of completion within 90 seconds. A press during a slow operator shutdown can
therefore end as an honest unclean stop, even though orderly teardown was
already in progress. The press neither restarts teardown nor extends its
own deadline.

QEMU 8.2.2 q35 routes its powerdown notifier to the fixed PM1 event, rather
than a control-method/GPE device. Its emulator implementation requires
PWRBTN_EN even to set PWRBTN_STS. Native confirmation of the exact candidate
pair is still required. the test machine's actual event form has not been observed;
physical short-press behavior is unproven. Events before arming, forced
long holds and wall-power loss are outside this contract.

Sources (specification-based implementation; no third-party code imported):

- [ACPI 6.5 hardware specification, §4.8.2.2.1 and §4.8.3.1](https://uefi.org/specs/ACPI/6.5/04_ACPI_Hardware_Specification.html)
- [QEMU v8.2.2 ICH9 powerdown notifier](https://github.com/qemu/qemu/blob/v8.2.2/hw/acpi/ich9.c)
- [QEMU v8.2.2 PM1 event implementation](https://github.com/qemu/qemu/blob/v8.2.2/hw/acpi/core.c)

Host tests exercise the actual FADT decoder and production `Button::arm` /
`poll` with fake PM1 registers, including W1C, unrelated and disabled events,
both blocks, stale status, enable rollback, repeated presses and the fixed
deadline, and `pass` for the reads per tick and the stalled-tick fallback. sshd's consumer tests cover repeated delivery and forged/damaged
records. They establish no native flush or physical-button claim.
