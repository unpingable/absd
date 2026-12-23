# Foreground PCM output

Launch the application with `graphical PROGRAM …` from an enrolled local shell
on an image with foreground graphics enabled.
After `graphics::Session::connect()` completes, its graphical writer authorizes
one PCM stream for that display generation. An ordinary launch has no writer.
`why sound` reports the policy and, in a shell holding the issuance permit,
whether the device is ready, absent or failed. The permit can inspect the
device and reserve a lease. An application needs the active writer to submit.
For an initialized HDA device, the command also prints the boot's cumulative
`HDA underruns=N` count after playback ends.

## Application interface

Applications mix or convert to signed 16-bit little-endian stereo at 48,000
frames per second, interleaved left then right. Submit whole frames in blocks
of 4 to 1,920 bytes (at most 10 ms). The kernel copies accepted samples into
bounded DMA storage. Each successful call accepts the whole
block. The caller can reuse its buffer on return.

- Rust uses `absd_runtime::audio::Playback::current()` and
  `playback.submit(&bytes)`, with errors returned as negative ABSD codes.
- C includes `<absd/audio.h>`. `absd_audio_available()` returns 1 when ready
  and 0 otherwise. `absd_audio_submit(pcm, bytes)` returns 0 on acceptance or
  a negative ABSD error. The kit includes this interface by default.
- Full returns `-11` without accepting any samples. Retry with application
  pacing or drop a period. A stale writer returns `-116`, absent hardware
  `-19`, a device failure `-5`, and an invalid period size `-22`.

Playback begins when the backend has a complete transfer. Submissions return
without waiting for the hardware to consume the period. There is
one active playback generation for the whole system. Capture and independent
mixed streams are outside the P5 interface.

On a graphical development image with the `fg-demo` example installed, run
`graphical fg-demo --tone` to play a two-second stereo test tone. The command
reports `FG-DEMO TONE FINISHED frames=96000` after it submits every block.

## Revocation

Release, exit and forced revoke use the graphical controller's ordinary
retirement path. The controller invalidates the generation under the same
kernel serialization used for submission. VirtIO Sound issues STOP and RELEASE and checks that its published
descriptors returned. HDA clears and checks RUN, resets the stream descriptor
and clears the playback ring before reuse. Both drivers bound their waits.
Unconfirmed stop or a transport error quarantines the device and its boot-pinned
DMA buffers. A closed graphical session cannot resume submission.

The shell reports status 130 for a confirmed forced interruption, as it does
for display. The kernel log records `PCM STREAM IDLE` (VirtIO Sound) or `HDA STREAM IDLE`
with `reason=revoked` or `reason=lease-ended` when a stream stops. Consult
`PCM DEVICE QUARANTINED` or `HDA QUARANTINED` and the accompanying DMA stop
records for device failure. Audio already
delivered to the host can remain in downstream buffers, particularly on a
remote listening route. Device submission, capture and speaker output have
separate evidence.

## QEMU playback

Use QEMU 8.2.2 with `virtio-sound-pci` and the ABSD `dev-vm` boot profile.
The driver is BSP-only. Issuance and the spawn-granted writer already use
the graphical path's BSP placement.

The operator development launcher, `scripts/boot-operator.sh`, attaches the
device with QEMU's `none` backend by default. Use a host that runs QEMU and
has a working PulseAudio socket for live output.

```sh
ABSD_QEMU_AUDIODEV=pa,out.frequency=48000,out.channels=2,out.format=s16 \
  sh scripts/boot-operator.sh OUT
```

For a headless WAV capture, use a fresh output pathname.

```sh
ABSD_QEMU_AUDIODEV=wav,path=/absolute/path/game.wav,out.frequency=48000,out.channels=2,out.format=s16 \
  sh scripts/boot-operator.sh OUT
```

Set `ABSD_QEMU_AUDIODEV=off` to omit VirtIO Sound. With a direct QEMU
invocation, add `-audiodev pa,id=absd-pcm` and
`-device virtio-sound-pci,audiodev=absd-pcm` to the graphical boot. The
audio backend is attached to the host running QEMU. A WAV capture on Bob
can be retrieved over SSH and played on the operator's workstation. The
earlier #96 AudioWorklet route is historical evidence from an experimental
build.

## Intel HD Audio candidate

The GENERIC planner lists PCI High Definition Audio controllers, including
the AMD Ryzen analog controller `1022:15e3` and QEMU's
`intel-hda` (`8086:2668`). HDA binds only when the kernel can install
a live DMA domain under Intel VT-d or AMD-Vi. The guided installer and
its installed storage profile reject HDA boot options. Leave their boot
entries unchanged. For development boots that use automatic selection,
request HDA with `hda-enable`. For an explicit containment profile, use
`dma-contain=hda@BB:DD.F` alongside any other required containment targets.

A missing or refused requester or remapper leaves HDA unbound and the boot
continues. An admitted HDA device takes priority over a planner-selected
VirtIO Sound device. A failure to initialize the selected device leaves PCM
unavailable for the boot. Use `why sound` in an enrolled local shell to see
the device state.

HDA polls LPIB because the contained controller has no assigned interrupt
path. The 48 kHz stereo S16 format consumes 192,000 bytes per second. A
200 ms scheduling budget, with twice that capacity for modulo cursor
disambiguation and two 4 KiB FIFO guards, requires 84,992 bytes. The ring
uses 28 PCM pages (112 KiB) for a 597 ms lap and a 299 ms half-lap.
The separate CORB, RIRB and descriptor-list pages bring the grant to 31
dedicated pages, within the VT-d service's 32-page limit.

When queued PCM runs out, the DMA stream plays silence and accepts future
submissions. One underrun is counted per starvation episode. An observation
gap of about 200–250 ms loses the trusted cursor. The driver checks RUN,
status and the position's bounds, then stops and resets the descriptor
before clearing the full ring and resuming on silence under the same lease.
That gap counts as an underrun if the stream was not already starved.
The count measures detected episodes. If the guest is delayed for an entire
lap, DMA may replay data before the CPU can recover the stream.

The automatic VT-d audio profile starts containment with the HDA target.
Other DMA devices require admitted containment targets to remain usable,
including a storage controller or USB keyboard the boot otherwise selects.
For a served VT-d guest, name the eligible NVMe disk and HDA together.
The planner's VT-d HDA precheck does not confirm scope until the take
checks finish.

For example, use these options with a contained q35 fixture and
`dma-contain=hda@00:09.0`. The AMD-Vi fixture uses
`-device amd-iommu,dma-remap=on` instead and requires a QEMU build with DMA
remapping and a kernel built with `contain-qemu-fixture`.

```text
-device intel-iommu,caching-mode=on -device intel-hda,addr=0x9,id=hda
-device hda-output,bus=hda.0,audiodev=pcm
-audiodev wav,id=pcm,path=output.wav,out.frequency=48000,out.channels=2,out.format=s16
```

A Linux codec dump from one CX20632 system identifies its headphone route. Speaker
wiring and GPIO control remain unverified. The kernel enables EAPD only
on a selected analog output that advertises it. Audio on that system remains
unqualified pending an owner-attended run.

On a candidate that stages the `pcm-tone` example in the release's `bin`,
run `graphical pcm-tone`. It plays 480 Hz left and 800 Hz right for about
two seconds. `graphical pcm-tone hold` gives time to interrupt the job and
check foreground withdrawal.

## Contained USB playback (pending kernel support)

This recipe requires the separately admitted multi-slot and USB audio kernel.

Add `usb-keyboard usb-audio dma-contain=xhci@BB:DD.F` to the boot options
for the AMD-Vi contained xHCI controller. The keyboard and audio device
use distinct slots on that controller. USB is the selected foreground PCM
route for this boot. A missing or unsupported USB binding leaves playback
unavailable.

The USB route accepts the same Session API and PCM format. It stages
incomplete milliseconds in the kernel and sends one 192-byte packet per
millisecond. Ring pressure leaves the submission available to retry. The
device uses only the controller's contained slot pages.

When a Session that submitted PCM ends, its generation loses submission
authority immediately and the driver discards any incomplete packet. The
xHCI pump confirms Stop Endpoint and resets the stopped endpoint's
dequeue pointer before making it idle. A later Session can then play on
the same binding. The `USB PCM FENCED` record identifies the generation
and close reason. `USB PCM SETTLED` reports completed and missed packets,
ring underruns, and the packets discarded from the transfer queue.
`USB PCM IDLE` confirms the endpoint is ready for another Session. The
shell can return before that confirmation. Unconfirmed settlement
quarantines the controller and reserves its DMA pages.

The supported profile is full-speed UAC1 playback with a synchronous or
adaptive isochronous OUT endpoint and a compatible 48 kHz alternate. In
QEMU, attach `usb-audio,multi=off` to the same `qemu-xhci` bus as
`usb-kbd`. Choose the xHCI PCI address in `dma-contain` to match it.
