# absd-kernel-boot/1 conformance vector

This shared packaging vector is identical in the kernel and platform
directories. The Multiboot2 header and note are outside PT_LOAD.
To regenerate the vector, copy fixture.S and fixture.ld into an empty
scratch directory. Set KERNEL to the absolute path of the kernel source.
From the scratch directory, use the pinned tool versions in kernel.json.

```sh
as --64 -g --debug-prefix-map="$PWD"=/build-root fixture.S -o fixture.o
ld -T fixture.ld fixture.o -o fixture.elf
python3 -I -B "$KERNEL/scripts/boot_kernel.py" create --input fixture.elf --boot kernel.boot --debug kernel.debug --manifest kernel.json
```

The remapped DWARF build directory preserves the original boot ELF.
It is a packaging fixture, not a bootable ABSD product. Both consumers verify
this exact packet; mutation tests separately exercise rejection behavior.
The recorded packager hash identifies this vector's producer, not any later
verifier checkout. Regeneration is an explicit contract/vector change.
