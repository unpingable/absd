# Exception-enabled C++ in the ABSD C kit

The C kit will offer an opt-in static, single-task C++ profile. Use the
pinned LLVM 18.1.8 source already recorded in [PIN](PIN) for libc++, libc++abi
and libunwind. The exact release archive supplies all three runtimes and the
shared CMake modules. The standing [licence policy](../provenance/config.toml)
allows Apache-2.0 WITH LLVM-exception. Preserve the applicable upstream
notices and record the component inputs. This work concerns an SDK profile.
An image that ships its output will need its own linked closure and notices.
[LLVM 18.1.8 release](https://github.com/llvm/llvm-project/releases/tag/llvmorg-18.1.8)

## DOSBox and prior work

The dispatched base has `compat/` but lacks `compat/dosbox/`. In the local
DOSBox lane at `828c6c827`, `compat/dosbox/build-dosbox.sh` stages pinned
DOSBox 0.74-3, SDL headers and ABSD patches, builds the C kit and POSIX
adapter, and passes `ABSD_CXX_DRIVER` as `CXX` to `sources.mk`. Its default
driver comes from the separate exception-enabled emulator runtime built
by `e68b636ed` and `22401795a`. That lane reported native execution of a
bounded C++ probe in `258474c86`. The C++0 and LLVM profiles available on
the dispatched base do not enable exceptions. Their documented results
still apply to those profiles.

The build uses GNU C++17, caller include paths, compile-only invocations
and a final link of objects and the ABSD POSIX archive. The kit driver
will support that interface and retain the prototype's narrow locale
support and Picolibc regex correction. DOSBox can then select the kit
driver through `ABSD_CXX_DRIVER` when its build uses the corresponding
kit. Its application patches, SDL glue, POSIX adapter, inputs and
distribution policy remain DOSBox's responsibility. This lane assesses
that route without changing the DOSBox worktree. The DOSBox script's
hard-coded CPU mask makes it unsuitable for this lane's run as written.

## Build and link

1. Extend the existing driver with a receipt-selected exceptions profile.
   Preserve the C++0 and LLVM consumers. Reuse the C kit's compile flags,
   startup object and archive ordering. Install the driver in the kit's
   `bin/` directory alongside `absd-cc`.
2. Build static libc++, libc++abi and bare-metal libunwind from a fresh,
   digest-verified source tree. Keep threads, TLS, filesystem,
   random-device, wide-character and time-zone support disabled. Enable
   exceptions, RTTI and the existing narrow localization path. Record the
   archive pin, applied patch, tool versions, kit archive identities and
   runtime output identities.
3. Use a C++ linker script that keeps LSDA and unwind tables in the RX load
   and exposes their bounds to bare-metal libunwind. Keep the C kit's image
   window, two PT_LOAD segments, and preinit, init and fini arrays. Use
   Picolibc's constructor and exit handling with the existing crt0.

The probe checks a pre-main static constructor, a function-local static
constructor, nested cleanup and rethrow, an RTTI cast and type comparison,
`std::string`, `std::vector` and `std::map`, then destruction during exit.
Host checks cover the compiler, layout, archive selection and deterministic
outputs. Exact guest output, clean process and resource teardown, and a
complete distress scan establish the ABSD execution result.

## Evidence boundary

Host linking checks the SDK. Guest execution checks the runtime separately.
Keep the build and boot identities with their respective outputs. Neither
result establishes that ABSD can rebuild the compiler.
