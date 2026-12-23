# PS/2 keyboard (`ps2-keyboard`)

The ordinary `local-input` option also probes this port when firmware reports it. See [Ordinary local input](GENERIC-X86.md#ordinary-local-input). The explicit combinations below describe the standalone driver.

The boot word `ps2-keyboard` brings up the keyboard port of an i8042
controller and feeds its keys to the same places the USB keyboard feeds:
the Console FIFO and the keyboard event seat
([KEYBOARD.md](KEYBOARD.md)). It exists for laptops whose built-in keyboard
is PS/2 behind the embedded controller and which have no serial port; the
first target is the Lenovo ThinkPad X270.

The installer and installed console can also select PS/2 automatically.
When a validated revision-one FADT on a BIOS boot lacks keyboard flags,
these consoles try a bounded keyboard handshake if USB input is unavailable.
A successful reply can come from firmware emulation. Confirm input by
typing. This fallback does not apply to UEFI, missing or refused ACPI,
or an explicit controller absence. A positive firmware declaration still
allows the ordinary local input path.

Outside automatic console selection, without the word the kernel does
not touch ports 0x60/0x64 (apart from the
existing reset fallback) and leaves IRQ1 masked. The word is read in any
position, so `durable=0 fsd served block-module ps2-keyboard halt-on-exit`
and `shell ps2-keyboard` both select it. COM1 input stays available.

## What is established

Host tests only. No QEMU boot and no physical machine has run this code
yet; `make ps2-keyboard-test` (part of `make laptop-test`) is the first
native check and its result is not recorded here. In particular nothing is
known about how the X270's embedded controller answers this sequence.

Covered by host tests: the bring-up state machine against a scripted
controller, the interrupt-side byte filter, the scancode decoder and the
route from a scancode through the unchanged USB translator into Console
bytes and seat events (`src/ps2/tests.rs`, `src/ps2_scancode.rs`). The
port accessors, the IRQ1 stub, the PIC unmask and the scheduler call in
`src/ps2_keyboard.rs` are compiled for the kernel target and otherwise
untested.

## Refused combinations

A refused line stops the boot after the `ABSD KERNEL BOOT` banner, so the
message is on the screen:

- `PS2 KEYBOARD REFUSED combination=usb-keyboard`: there is one seat, one
  translator state and one Console keyboard source.
- `PS2 KEYBOARD REFUSED combination=ap-or-test`: kernel AP fixtures and test
  or pressure modes. Operator SMP keeps the 8259 on the BSP virtual wire,
  masks AP LINTs and runs the keyboard pump only on the BSP.

`dma-contain=` also refuses the word. The keyboard does no DMA; the pair
is refused only because it has not been run.

## Bring-up

Configuration is best-effort, as FreeBSD's atkbd does it
(`sys/dev/atkbdc/atkbd.c` `probe_keyboard` and `init_keyboard`, with
`atkbdc.c` underneath; upstream main 58f13a881f17). The i8042 has one
output buffer for controller answers, keyboard bytes and, on some
controllers, aux bytes, and the status register does not say for certain
which source a byte came from. No sequence can prove that a byte read was
the controller's answer, so the driver does not refuse a controller for
lack of that proof. It reports what it read and runs the keyboard.

The device reset (FF) is never sent. With interrupts disabled and IRQ1
still masked:

1. Status FF means no controller: `absent`.
2. Disable port 1 (AD) and the aux port (A7), then discard what the output
   buffer holds until 100 ms pass with nothing arriving, two seconds at
   most (atkbd.c:1306-1310; `empty_both_buffers`, atkbdc.c:922-966). A key
   held through bring-up only makes this stop at its limit.
3. Read the configuration byte (20) and keep it. No answer within 200 ms
   is `config-timeout`, as FreeBSD's probe fails there (atkbd.c:1312-1320).
4. Send the controller self-test (AA) after the save, because "some
   controllers seem to set the command byte to particular values" on it
   (atkbd.c:1322-1329), and wait up to one second for an answer
   (`test_controller`, atkbdc.c:1060-1085: `KBD_MAXWAIT` 5 x
   `KBD_RESETDELAY` 200 ms). The answer is only reported (`selftest=`,
   `none` when nothing answered). Then drain again until 10 ms are quiet.
5. Write a byte derived from the saved one (60): port-1 interrupt,
   translation and both clock-off bits set, aux interrupt clear, system
   flag and reserved bits as firmware left them. FreeBSD keeps firmware's
   translation bit (atkbd.c:1491-1494); this driver decodes set 1 only, so
   it asks for translation. Port 1 stays inhibited, so a keyboard that is
   already scanning holds its bytes. Send A7 again, so the aux port is off
   even if AA reset the byte and the write did not stick.
6. Read the byte back twice while port 1 is still inhibited. FreeBSD does
   not read it back (`set_controller_command_byte`, atkbdc.c:1166-1187);
   here the reads decide only what is reported. `translation=on` means
   both reads answered, agreed, and had the port-1 interrupt and
   translation bits. Anything else is `translation=unverified`, and the
   keyboard still runs.
7. Enable port 1 (AE) and drain until 10 ms are quiet: what the keyboard
   held arrives now. Send F4 (enable scanning) and wait up to 200 ms for
   ACK. Any other answer, or none, is another attempt, three in all
   (`send_kbd_command`, atkbdc.c:633-646, `KBD_MAXRETRY`). Scancodes from
   a held key are discarded while waiting. No ACK in any attempt is
   `no-ack`, or `resend-limit` if the last answer was RESEND. FreeBSD's
   init fails too when the device does not answer (atkbd.c:1449-1453).
8. Unmask IRQ1 and print, on the screen and on serial,
   `PS2 KEYBOARD READY translation=on|unverified firmware=0x...
   readback=0x...,0x... selftest=0x...|none discarded=N` (`none` for a
   read-back nothing answered).

**If keys come out wrong**, look at this line. `translation=unverified`
means the controller may be sending untranslated set-2 bytes, which this
driver decodes wrongly. The bring-up cannot tell this apart from a stray
byte that took a read-back's place. Neither case affects anything but
keystroke decoding.

Only an unflagged port-1 byte is taken as an answer (to 20, AA or F4).
One the status marks as aux (bit 5), timeout (bit 6) or parity (bit 7) is
discarded, and the wait continues within its bound.

Every wait is a bounded number of one-millisecond delays on the PIT, and
the delay itself gives up on a TSC bound if the PIT stalls. Any failure
prints `PS2 KEYBOARD UNAVAILABLE reason=<name> status=0x...`, leaves IRQ1
masked, and the boot continues without the keyboard. The names are
`absent`, `input-stuck`, `config-timeout`, `no-ack`, `resend-limit` and
`clock-stalled`. `status` is the status register read when the line is
printed. `firmware=`, `readback=` and `selftest=` follow once they were
obtained. After a failure that follows the configuration read, port 1 is
disabled again (AD) if the controller still accepts a command.

The aux port (TrackPoint, touchpad) is left disabled for the rest of the
boot. There is no mouse support.

## Input path

IRQ1 (vector 0x21) reads status, and data only while the output buffer is
full, at most 16 bytes per interrupt. An aux byte is read and discarded so
it cannot block port 1. A byte flagged with a parity or timeout error is
dropped and queued as an overrun. Everything else goes into a 64-byte ring.
The stub acknowledges the PIC in every case. Once per tick the scheduler
pump makes the same pass, so a missed edge cannot leave the output buffer
full for good.

The pump decodes scancode set 1 (the controller translates the device's
set 2): make and break, the E0 keys (arrows, Insert/Delete/Home/End/Page
Up/Page Down, right Ctrl and Alt, keypad Enter and slash, GUI and
Application keys). The fake shifts E0 2A, E0 AA, E0 36 and E0 B6, the Pause
sequence and Ctrl-Break are ignored. ACK, RESEND and ECHO bytes are counted
and ignored.

Keys are translated to USB HID usages and kept as the set of keys seen
down and not yet up. Each change is rendered as an 8-byte HID boot report
and given to the translator the USB path uses, so the keymap, Shift, Caps,
Ctrl combinations (including the Ctrl-] console prefix), text focus and the
seat's PRESS/RELEASE/SYNC/LOST records are the existing ones. The keymap is
US only. Navigation, function and keypad keys reach the seat as events and
produce no Console text, as on the USB path.

Differences from a USB keyboard that follow from PS/2 reporting edges
rather than state:

- **Baseline.** The device cannot be asked which keys are down. The seat
  gets its first baseline from the first key edge after bring-up, so CLAIM
  returns `-11` until a key is touched. A key already held during bring-up
  is unknown until it repeats or is released. Every baseline is inferred
  from edges, never reported by the device.
- **Attachment.** The device cannot be enumerated or hot-plugged. It is the
  seat's boot attachment (1) for the whole boot; the driver never fences or
  recovers the source. If bring-up fails the seat is left as in a boot with
  no keyboard.
- **Loss.** An overrun (00 or FF), a flagged byte, a ring overflow, or a
  device self-test completion (AA while left Shift is not down) means edges
  were lost. The tracked set is cleared, the seat gets LOST (reason
  rollover) and then SYNC with nothing down. A key still physically held
  is seen again at its next repeat or ignored at its release. This trades a
  possible extra character for never leaving a modifier stuck.
- **AA.** In set 1 the byte AA is both left-Shift release and self-test
  completion. It is taken as the release only while left Shift is tracked
  down.
- **More than six keys.** The report becomes HID ErrorRollOver, as a boot
  keyboard would send, until six or fewer are down.
- **Repeat.** There is no key repeat. The USB path has none either: a held
  key is one press. The device's typematic make codes are counted and
  dropped, so holding a key neither repeats on the Console nor adds seat
  events.

## Testing

Host: `cargo test --workspace --exclude absd-user` runs the `ps2::` and
`ps2_scancode::` tests; `scripts/test-laptop-capture.py` covers the typing
steps of `scripts/laptop-boot.py`.

Native: `make ps2-keyboard-test` boots `shell ps2-keyboard halt-on-exit`
on the laptop-shaped QEMU machine (q35, OVMF, no serial port, no USB
keyboard), types `hello-b` and `quit` with HMP `sendkey`, and requires the
commands' output in the screen transcript; a second boot requires the
`usb-keyboard` refusal. QEMU's i8042 is not an embedded controller, so a
pass there says nothing about the X270.

## Graphical pointer

Add `ps2-pointer` to a `ps2-keyboard` boot to enable the i8042 auxiliary
port. The keyboard interrupt stays on IRQ1. The scheduler polls the shared
output register for aux bytes and keeps the streams separate using its AUX
status bit. The mouse sends either three-byte PS/2 or four-byte IntelliMouse
ID 3 packets, identified at probe time. `PS2 POINTER READY wheel=1` means the
four-byte format was selected. A dropped or flagged aux byte invalidates
the partial packet. A missing start bit at a packet boundary also starts a
search for a new header. While searching, the decoder accepts candidates
with bit 3 set and both overflow bits clear. The first candidate packet and
its first clean successor can deliver motion only. Buttons resume with the
next clean packet. A missing start bit or overflow during confirmation
restarts the search. Tentative motion does not clear held-button
suppression. At an established boundary, axis overflow continues to
produce bounded motion. The stream has no checksum, so sufficiently many
successive payload bytes can still mimic valid headers.

Each attempt can reject up to 16 candidate headers, the controller's
existing per-service byte budget. A second transport gap during a search
also fails the current attempt. If buffered data does not restore framing
after a failed attempt, the scheduler tries F4 (enable streaming) using
the existing auxiliary ACK and resend bounds. This keeps the negotiated
packet size. A complete packet clears the failed-attempt history. Silence
does not fail an attempt. A partial packet ages out after 20 BSP ticks
of silence.

Three failed attempts or three completed recoveries within 1,000 BSP ticks
fence pointer delivery for the boot. The recovery budget counts completed
searches and reset announcements, so repeated false recoveries cannot
clear it. Three matches the existing device command retry limit. The
roughly one-second window uses the controller self-test budget and lets
isolated events age out. `PS2 POINTER LOST framing` reports the fence.

A quiet `AA 00` prefix marks the mouse's self-test announcement. The driver
waits 20 BSP ticks after the second byte, so a complete packet with the
same prefix still produces bounded motion at an established boundary.
The scheduler reruns mouse enable and wheel negotiation, preserving
keyboard input during the transaction. `PS2 POINTER RESET wheel=0` or
`wheel=1` reports the new format. The first packet after successful
negotiation contributes motion only. A failed negotiation fences pointer
delivery and reports `PS2 POINTER LOST reset`. The keyboard remains available.

For one root-port USB HID boot mouse, boot with `ps2-keyboard usb-pointer=mouse`.
For QEMU's USB tablet, use `usb-pointer=tablet` with `ps2-keyboard`. Tablet
positions map to physical framebuffer pixels before the driver differences
them. The first position of each Session or rebind seeds the difference.
A boot mouse can send three-byte reports or the four-byte
relative wheel extension. The generic three-byte format has no wheel.
USB pointer mode shares the existing one-device xHCI driver and its pages.
Use a separate keyboard transport in this mode. It requires a BSP-only
ordinary boot and the existing xHCI binding admission. On bare metal,
select the admitted controller with
`dma-experimental dma-uncontained=xhci@BB:DD.F`. In the QEMU diagnostic
profile `dev-vm` admits the supported emulated xHCI. `USB POINTER READY` identifies the selected mode. The first
completed USB report can belong to a TD posted before the current foreground
activation. Motion from that TD is dropped. A supported USB pointer can
rebind through the bounded xHCI successor path after verified clean
retirement. A quarantined controller stays unavailable.

Pointer reads require the active display generation, a read-capable display
handle and the bound foreground child's PID. The queue retires with the
display. A button already held at the handoff stays suppressed until release.
On overflow, the queue combines unread motion and wheel deltas and keeps
the latest held-button mask. A sum too large for the wire fields drains
over multiple reads. Source loss discards unread reports and releases any
buttons already delivered as held, then reports pointer unavailable. The
Session remains active and accepts fresh input after successful PS/2
resynchronization or USB rebind. The operator can see the available source
with `why graphical`. After a successful PS/2 probe, the same command
reports the boot's completed resynchronization count, even after a fence.
