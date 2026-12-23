# DOS (emulated) on ABSD

DOSBox 0.74-3 is an optional native ABSD application that emulates a PC.
This document records the original DOS-0 and DOS-1 evidence on its exact
historical kernel. Preview 5 tracks interactive DOS DOOM separately under
the interactive games profile. That workload
requires fresh native execution, graphics session custody and an explicitly
granted game directory. Audio is NOT IMPLEMENTED.

## Observed result

`run-02/dos0-05/COMPLETE.json` records a passing ABSD boot on a build host at platform `2b5b4ecdacc58158fe8ef8b30944142b60f1ed6c` with kernel `82e470de1850b55fef0632cad248e5a18d8433ae`.

The native application ran original DOSBox 0.74-3 and a generated 58-byte COM program through the interpreted CPU, DOS, BIOS, shell, and virtual drive. The program printed a banner, accepted one real Shift+A keyboard sequence through SDL, DOSBox's mapper and the BIOS keyboard path, echoed it, and exited with guest status zero.

The complete decoded process interval was exactly 19 bytes:

```text
DOS0 READY\r\nKEY=A\r\n
```

The pinned kernel's `scripts/check-external-output.py` accepted those bytes. The serial log then contained:

```text
EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0
EXTERNAL WORKLOAD OK
ABSD BOOT OK
```

Serial SHA-256: `c9dc90848106a8c1a7083b0b18d982bb69372285ee094c21f48b5bd7f0b0866a`. Zero live QEMU followed the run. The occurrence-owned 240,887,730-byte remote work directory was removed only after the exact output and resource checks passed. Independent final implementation review returned **ACCEPT** within the DOS-0 scope (`run-02/review-dos0-final/VERDICT.md`, SHA-256 `40706ee4a3740846969328481f651568ce7a06bc7cfb769be2ea967735d25a4b`); the separate acceptance record is `run-02/dos0-05/ACCEPTANCE.json`.

Earlier occurrences `dos0-01` through `dos0-04` remain failed initialization/allocation attempts. They do not contribute to this result.

## DOS-1 offline and ABSD evidence

At platform `5ee32f161e44af07a993c831e7feed7f31a241a0`, original DOSBox boots the official FreeDOS 1.3 floppy through its real boot sector and BIOS disk path. The derived image changes only `FDAUTO.BAT` to skip the installer; its SHA-256 is `c1138883454530c79e0df1a69b18a84e2833883c6b487ad0e3ad82ccc5eff422`. The original kernel and FreeCOM binaries are unchanged. Raw floppy slot zero is memory-backed and read-only, and effective guest RAM is bounded to 4 MiB.

The offline run supplies `1ver\r` through the real SDL, mapper and guest keyboard path. It reaches FreeDOS and FreeCOM, completes `ver`, and produces exactly `DOS1 VERIFIED\n` (14 bytes). Native argv is empty; an in-memory `[autoexec]` supplies the two boot commands without any argv pointer mutation. The observer uses `MEM_BlockRead` at physical `0xb8000` and requires `FreeDOS`, `A:\>ver`, the canonical `FreeCom version` response, and a returned `A:\>` in that order. The startup banner and typed command alone cannot succeed. It exports 993 bytes of actual guest text under `DOS1 VGA TEXT BEGIN` on standard error. Missing evidence, a wrong shell, a fatal error, forced EOF, or an attestation write failure cannot return zero; a write failure is permanent and cannot be retried into a valid marker.

`run-02/dos1-05` then ran on Bob through `vm-admit` with native ELF `e3c580f54e02dbe3b09ea5d2ee7ad528b8cecd3931edf4285b7474153a19b77a` and kernel `82e470de1850b55fef0632cad248e5a18d8433ae`. The pinned decoder accepted exactly 1027 bytes: the 14-byte attestation followed by 993 bytes of actual guest evidence. Serial contains `EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0`, `EXTERNAL WORKLOAD OK`, and `ABSD BOOT OK`; its SHA-256 is `d1c63a5025665ffe1796de25f231f6e01d3698b18c60c9a5eab2f0a041864a02`. Lease `75d8c3fd3c47` retired with no live QEMU, and the 255,658,400-byte occurrence work directory was removed after the exact checks (`CLEANUP.txt`, SHA-256 `afbe8431bb321a2c3e9c02d0780cc22fdc3de66514ecf52182564f718dcc0ec5`).

The full expected stream is `host.stdout + host.stderr`, since the serial decoder captures both the attestation and guest evidence. The complete stream must match, not just its 14-byte prefix. Independent oracle ACCEPT is `0b67a8845a669e5174c95bd6bf3d950190f2d5a766216e1c6cfbbc9b317498ed`. `dos1-04` remains a failed occurrence against the original 14-byte-only expected file; its result is not rewritten. Independent final review returned **ACCEPT** for this bounded DOS-1 milestone (`run-02/review-dos1-final/VERDICT.md`, SHA-256 `5a692c853416622a9f70c79521ba128571561fe17d526f694339a8ede0bc5be9`). The separate acceptance record is `run-02/dos1-05/ACCEPTANCE.json`. Host-only runtime mocks are not linked into the native candidate.

DOS-1 does not provide persistence, graphical presentation, audible PCM, Ultima VII, Voodoo/unreal-mode behavior, or distribution clearance. Package-license review is still required for the FreeDOS aggregate, and the platform's full provenance inventory remains **UNKNOWN** because 17 existing dependency sources, beginning with `codspeed 5.0.1`, are unavailable.

## Exact inputs

| Input | SHA-256 |
| --- | --- |
| DOSBox 0.74-3 archive | `c0d13dd7ed2ed363b68de615475781e891cd582e8162b5c3669137502222260a` |
| SDL 1.2.15 archive | `d6d316a793e5e348155f0dd93b979798933fb98aa1edebcc108829d6474aad00` |
| Kernel archive | `8c05c011bff81ef791fb153aedc38fdba5269470cebc930baf139c2a7d703af1` |
| Generated COM, 58 bytes | `4064cf748c8e44ee61a3d2073d6b0da147b1aeacac66c21cfdcb13e02503332c` |
| Native DOSBox ELF, 2,845,216 bytes | `5c592b0ffa3c9fd10f345fad7e890379245381541ba4f4e32935edacfb710cde` |
| ELF map | `0f01caa929bced4f5cd2f2e4a774e5982b8fc6d57b9bb0f0c01db123f02c1c3e` |
| Expected output, 19 bytes | `43646be406fd13714d2f85f60561c8afebe4fdec88cba9400d18cd4433d9a1bb` |
| One-byte `A` input | `559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd` |

The C kit was clean at `2b5b4ecd` and used `ABSD_PROGRAM_NAME=dosbox` and `ABSD_PROGRAM_ARGS='-c dos0.com -c exit'`. Its `libc.a` hash was `8c16a425e1973ecb4dace7db356568e2c13b18a4a21d4cdc01dd3d9f59f88fd4`; its `libabs.a` hash was `927fe8a519fea74260fbe93bcd06ed54a4a21d7041974bda1518b7adff78ce33`. The POSIX archive hash was `9f3f0440ffceee3cd9bcb117c2855a48ff41c41cb022a33bbc7236bb78e8b3d3`.

The accepted emulator runtime at `ac78b6be` was reused because its relevant source paths were unchanged. It was not rebuilt successfully in this tranche: the separate rebuild attempt timed out waiting for host load before CMake started. Its actual ABSD probe is `run-02/runtime-01/COMPLETE.json`. The linked libraries were:

- `libc++.a`: `66f28058e661f806e1a0b090ebce96769458c4fffb5c7e0ee60215c7449fa941`
- `libc++abi.a`: `ff33a28939a528351cffece42350df3813aefbe8b41baf7aa7ca1fddea10e4f0`
- `libunwind.a`: `328ad992961c69d998cd170e2e55f4d95c773f6e627d766d5f89d43c618c27bf`

That probe covers nested exception unwinding, `dynamic_cast`, and `std::ostringstream`; it is not a general C++ ABI qualification.

## Host boundary and resource limits

The build uses the interpreted `normal` core only: no dynamic x86, dynrec, x86 FPU assembly, JIT, networking, direct serial, X11, host threads, or dynamic loading. The SDL shim supplies in-memory surfaces, native time/input, silent audio, and absent joystick/CD-ROM devices. Unsupported subsystems fail explicitly.

DOS-0 guest RAM is capped at **1 MiB**. The COM needs 64 KiB, while the static image plus the default 16 MiB guest allocation exceeded the historical kernel's 32-page-table budget and caused `std::bad_alloc`. The cap is a fixture resource bound, not a general game configuration or a kernel heap increase.

After successful execution setup, the observer compares the 58 loaded bytes at `psp:0100` against the fixture and records that PSP. Requested names and failed loads cannot select a process. `device_CON::Write` supplies `dos.psp()` and forwards only that selected PSP with complete-write checking. Only matching termination closes capture and records guest status. Foreign writes, unexpected execution transitions, unmatched termination, and repeated fixture attempts fail rather than contaminating evidence. Startup logging is bounded to 4096 bytes and is not flushed into a successful fixture interval. Fatal errors return status 70; `std::terminate` preserves status 134 and flushes bounded diagnostics. Forced EOF after input also returns 70.

This proves console output, a real keyboard key, guest exit zero, and native resource cleanup. It does **not** prove:

- graphical output or host pixel presentation;
- audible PCM or a host audio device;
- FreeDOS boot, Ultima VII, Voodoo/unreal-mode behavior, or saves;
- general SDL coverage, a process tree, general C++ ABI support, or release readiness.

No game content is built into the application or transferred with its inputs.

## Build and replay

Use fresh source and output roots; `build-dosbox.sh` refuses to reuse them. The staging script verifies both archives and preserves their notices. `ABSD_CXX_BUILD` names the accepted emulator runtime, not the ordinary C++0 profile.

```sh
env ABSD_DOSBOX_SOURCE_ARCHIVE=/path/to/dosbox-0.74-3.tar.gz \
    ABSD_SDL_SOURCE_ARCHIVE=/path/to/SDL-1.2.15.tar.gz \
    ABSD_CXX_BUILD=/path/to/accepted/cxx-emulator \
    ABSD_DOSBOX_BUILD_ROOT=/path/to/new/dosbox-build \
    compat/dosbox/build-dosbox.sh
```

The platform check runs the DOS host checks against the original DOSBox,
shim mocks and pinned FreeDOS archive. Set `ABSD_DOSBOX_SOURCE_ARCHIVE`,
`ABSD_SDL_SOURCE_ARCHIVE` and `ABSD_FDOS_SOURCE_ARCHIVE` to local copies
with the hashes in the three pin files under `compat/dosbox/`.
`ABSD_PROFILE=full` requires the archives and fails if a required variable
is empty or unset. Core and standalone runs with missing inputs report
`ABSD … SKIPPED reason=missing-input` with the missing variable names and
`outcome=NOT_RUN`. A supplied path must name the pinned archive. The checks
can also run individually:

```sh
python3 -I scripts/test_dos0_fixture.py
python3 -I scripts/test_dosbox_sdl.py
python3 -I scripts/test_dosbox_host.py
python3 -I scripts/test_fdos_media.py
python3 -I scripts/test_dos1_memory.py
python3 -I scripts/test_dos1_host.py
```

The full profile also runs `sh scripts/test_dos1_build.sh` to build and
inspect the FreeDOS-probe ELF. Set `ABSD_CXX_BUILD` to the accepted
emulator runtime prefix and `ABSD_DOSBOX_BUILD_ROOT` to a new directory.
The core profile reports this target build as `NOT_RUN`.

For an admitted disposable target, archive the pinned kernel and transfer `dosbox`, the one-byte input, and `expected.txt`, checking every hash remotely. Run from an `absd-noble` environment with the pinned QEMU:

```sh
timeout -k 5s 240s make -C /path/to/occurrence/work/kernel external-test \
    QEMU='qemu-system-x86_64 -cpu max,vendor=GenuineIntel,+rdrand' \
    EXTERNAL_USER_ELF=/path/to/occurrence/work/emulator \
    EXTERNAL_INPUT=/path/to/occurrence/work/input \
    EXTERNAL_EXPECTED=/path/to/occurrence/work/expected.txt
```

Use a disposable build host with sufficient capacity. Fetch the serial log and independently verify:

```sh
python3 -I /path/to/pinned-kernel/scripts/check-external-output.py \
    /path/to/occurrence/external.serial.log /path/to/occurrence/expected.txt
```

Do not replace the exact decoder with a text search. Preserve failed work for diagnosis; remove completed work only after the exact checks and lease/process reconciliation.

## Managed DOS DOOM

Build with `ABSD_DOSBOX_PROFILE=game` using a fresh DOSBox and C-kit build
directory. Install the resulting ELF as `/bin/dosbox` and provision
`/home/operator/doom-dos` with `SMMU.EXE`, `SMMU.WAD`, and the Freedoom 0.13.0
Phase 1 IWAD as `DOOM.WAD`. Use the same IWAD bytes as native Doom.

From the enrolled local console run:

```text
graphical access run --only /home/operator/doom-dos -- dosbox
```

The shell uses its existing FSD child-mount mechanism to derive one
writable mount, so SMMU can write its config when it quits. DOSBox checks the server's mount list, acquires the existing
foreground graphics session, and runs SMMU in E1M1 from C:. The game profile
uses the interpreted core, the full TLB, and fixed startup options. It uses
the graphical session for drawing and physical key presses and releases.
Use the arrows to move and turn, Ctrl to fire, Space to use, and F10 then
Y to quit. The foreground supervisor reports the return to the console.
A confirmed revocation uses exit status 130 and the supervisor's reason
in `why graphical`. PCM is pending the foreground audio capability.

A DOS exit other than a plain zero from SMMU makes the emulator exit with status
2 and print one `DOS-GAME FAILED:` line. It names `psp_attributed`,
`dos_exit_code` and `tsr` separately; `dos_exit_code` and `tsr` read
`unobserved` when no termination of the launched SMMU PSP arrived. The
emulator also refuses to start (`DOS-GAME CAPABILITIES REFUSED`, status 2)
unless its launch carried only the standard streams, the terminal size cell,
the read-only kernel diagnostics handle, the foreground pair, the display and
one file server channel, and names the roles it did get. A network channel, a
second file server channel, session control and any other role fail that
check before SDL starts.

`SMMU.EXE` is the official CWSDPMI r7 `CWSDSTUB.EXE` (with the DJ Delorie
go32 stub) followed by a UPX 3.08 packed DJGPP image. Distribute it with the
CWSDPMI notice and source location, the UPX licence and the unmodified UPX
strings; the media records name the terms and what is not yet verified.

## Source and license boundary

The game profile is available as a separate optional development package.
See [the DOS package instructions](../compat/dosbox/README.md) for the
pinned DOSBox and SDL sources, the link inputs, how to rebuild the
executable and how to stage an explicit installation. The game uses
DOSBox's built-in DOS shell. The FreeDOS live-boot fixture remains part
of DOS-1 development coverage.

## Review scope

The independent review packet includes exact source, host checks, the passing serial log, cleanup receipt and prior source-rejection history. Any acceptance is limited to DOS-0 as described above. FreeDOS, game input, graphics, audio, persistence and Voodoo require separate implementations and evidence.
