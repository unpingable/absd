# absd-kernel-boot/1 conformance vector

This shared golden vector is identical in the kernel and platform repositories.
The kernel producer created kernel.debug, kernel.boot and kernel.json from the
included assembly and linker script with GNU as/ld, GNU objcopy and LLVM 18.
Its Multiboot2 header and note are outside PT_LOAD. The full debug ELF retains
the original build bytes, including its historical temporary DWARF source path.
It is a packaging fixture, not a bootable ABSD product. Both consumers verify
this exact packet; mutation tests separately exercise rejection behavior.
The recorded packager hash identifies this vector's producer, not any later
verifier checkout. Regeneration is an explicit contract/vector change.
