# Stage 2 recipe checker fixture

The ISO build section from the Stage 2 validation request, as used for the D2 rebase onto composition 3. The host checker reads these commands as input.

## Stage 2 scenario ISO builds

Each command is `make external-iso`; copy `build/absd-external.iso` to the named ISO immediately after that command so the next build cannot overwrite it.

Scenario 1, two CPUs:

```sh
make external-iso \
  EXTERNAL_TARGET="$T/runtime-smp/s1-2" \
  EXTERNAL_USER_ELF="$T/runtime-smp/user/mem_object_test.elf" \
  EXTERNAL_INPUT="$T/runtime-smp/s1.input" \
  EXTERNAL_EXPECTED="$PWD/tests/runtime-memory-smp/s1.expected" \
  EXTERNAL_KERNEL_FEATURES=memory-object-experiment,executable-memory-experiment,frame-admission-v0,runtime-memory-smp,smp-operator \
  EXTERNAL_BOOT_OPTIONS="durable=0 net fsd served smp-operator=2"
cp build/absd-external.iso "$T/runtime-smp/iso/s1-2.iso"
```

Scenario 1, four CPUs (same command except these values):

```sh
make external-iso \
  EXTERNAL_TARGET="$T/runtime-smp/s1-4" \
  EXTERNAL_USER_ELF="$T/runtime-smp/user/mem_object_test.elf" \
  EXTERNAL_INPUT="$T/runtime-smp/s1.input" \
  EXTERNAL_EXPECTED="$PWD/tests/runtime-memory-smp/s1.expected" \
  EXTERNAL_KERNEL_FEATURES=memory-object-experiment,executable-memory-experiment,frame-admission-v0,runtime-memory-smp,smp-operator \
  EXTERNAL_BOOT_OPTIONS="durable=0 net fsd served smp-operator=4"
cp build/absd-external.iso "$T/runtime-smp/iso/s1-4.iso"
```

Scenarios 2, 3, and 4, all two CPUs:

```sh
for n in 2 3 4; do
  make external-iso \
    EXTERNAL_TARGET="$T/runtime-smp/s$n" \
    EXTERNAL_USER_ELF="$T/runtime-smp/user/mem_object_test.elf" \
    EXTERNAL_INPUT="$T/runtime-smp/s$n.input" \
    EXTERNAL_EXPECTED="$PWD/tests/runtime-memory-smp/s$n.expected" \
    EXTERNAL_KERNEL_FEATURES=memory-object-experiment,executable-memory-experiment,frame-admission-v0,runtime-memory-smp,smp-operator \
    EXTERNAL_BOOT_OPTIONS="durable=0 net fsd served smp-operator=2"
  cp build/absd-external.iso "$T/runtime-smp/iso/s$n.iso"
done
```

Scenario 5, test-only one-shot missing ACK:

```sh
make external-iso \
  EXTERNAL_TARGET="$T/runtime-smp/s5" \
  EXTERNAL_USER_ELF="$T/runtime-smp/user/mem_object_test.elf" \
  EXTERNAL_INPUT="$T/runtime-smp/s5.input" \
  EXTERNAL_EXPECTED="$PWD/tests/runtime-memory-smp/s5.expected" \
  EXTERNAL_KERNEL_FEATURES=memory-object-experiment,executable-memory-experiment,frame-admission-v0,runtime-memory-smp-test,smp-operator \
  EXTERNAL_BOOT_OPTIONS="durable=0 net fsd served smp-operator=2 runtime-memory-missing-ack"
cp build/absd-external.iso "$T/runtime-smp/iso/s5.iso"
```

`runtime-memory-smp-test` is not a production feature. It does not include `test-init`; the ordinary external-workload init still runs. Production scenario 1–4 images contain no missing-ACK hook.

## Stage 2 guest runs and oracles
