# Develop a small program on ABSD

Use the local shell. No host compiler or network is needed for this
exercise. `release` identifies the running image. On this candidate
`which cc` reports `/bin/cc`. If it is missing, check your image before
continuing. The host SDK in `man porting` is a separate option.

## Compile and change a program

Choose an unused directory and stop if the first line fails.

```sh
cd /home/operator && mkdir workshop && cd workshop
echo '#include <stdio.h>' > hello.c
echo 'int main(void) { puts("Hello"); return 0; }' >> hello.c
cat hello.c
cc hello.c -o hello && ./hello
```

Expect `Hello`. If compilation fails, read the diagnostic before
running anything. An older output can remain after a failed rebuild.

Start `ed -p '* ' hello.c`. At its prompt enter these lines separately.

```text
2s/Hello/Hello again/
1,$n
w
q
```

Check the numbered listing before writing. Back in the shell, compile
and link in separate steps to see where the object fits.

```sh
cc -c hello.c -o hello.o && cc hello.o -o hello && ./hello
file hello
tar -cf hello.tar hello.c
tar -tf hello.tar
sha256sum hello.tar
sync
```

Expect `Hello again`. The archive carries source. It isn't an installable
package. After a clean restart, `cd /home/operator/workshop` and run
`./hello`. Keep a separate copy of the source archive.

## Porting checklist

- Use the native entry point and standard streams or named files within
  your session's view. For an example that reads stdin, try the
  [line length exercise](OPERATOR.md#bring-in-software).
- Use `-I` for header directories and `-D` for definitions. Link static
  objects and archives in order and specify the output with `-o`.
  The resident LLVM 18 stages use optimization level zero. General
  compiler flags, library search and dynamic linking are unavailable.
- Start small. `man make` covers supported recipes. Subprocesses need
  spawn rights and share the session budget. Use `man process`,
  `man handles` and `man filesystem` before assuming Unix semantics.
- A package launched with standard I/O alone has no normal workspace
  access. Pass file contents with shell redirection. Inspect the
  declared authority and compatibility with `pkg inspect` before use.

## Reading the system source

In the assembled tree, start with the component revisions and omissions
in [SOURCE-MANIFEST.toml](SOURCE-MANIFEST.toml). Review the
[native C interface](platform/docs/C-INTERFACE.md), the
[package format](platform/docs/NATIVE-PACKAGES.md) and the
[window manager](platform/docs/MWM.md). The installed manual sources
are in the Platform and Utils components.

Keep the original extracted tree clean. From its root run
`python3 tools/check_inputs.py .` before adding build outputs. That check
compares inputs with the manifest. Building the kernel, reproducing an
installer and verifying its behavior are separate tasks. Match the
toolchain and corresponding sources to the actual release before
rebuilding. A host executable is not a native ABSD program.
