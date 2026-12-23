BOOT_ISO := python3 -I "$(CURDIR)/scripts/boot_iso.py"
KERNEL := target/debug/absd-kernel
# The production kernel's no-option ISO: since #185 it boots the
# authority-free console shell (docs/INIT-TEST-SEPARATION.md).
ISO := build/absd-kernel.iso
# The mode-0 suite is test-init only (#185): its explicit `suite` ISO uses
# the test-init kernel `fpu-build` produces.
SUITE_KERNEL := build/fpu/target/debug/absd-kernel
SUITE_ISO := build/absd-suite.iso
# #188 slice 3: the production init profile plus the NIC and USB-keyboard
# fault hooks; qualification only, never an ordinary/operator/served/physical image.
FAULT_KERNEL := build/fault-qual/target/debug/absd-kernel
QEMU := qemu-system-x86_64
INIT_HEADROOM_CHECK_DIR ?= build/init-headroom-check
# Map source paths in every kernel compilation unit, including dependencies.
KERNEL_CARGO = sh scripts/kernel-cargo.sh
KERNEL_X86_RUSTC = $(KERNEL_CARGO) rustc --bin absd-kernel $(KERNEL_BUILD_ARGS)
KERNEL_X86_FLAGS = -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
LLVM_READOBJ ?= llvm-readobj-18
# Optional Cargo arguments for the ordinary x86 link (before the rustc flags).
KERNEL_BUILD_ARGS ?=
EXTERNAL_TARGET := build/external/target
EXTERNAL_KERNEL := $(EXTERNAL_TARGET)/debug/absd-kernel
EXTERNAL_INPUT ?= tests/external-input.txt
EXTERNAL_EXPECTED ?= $(EXTERNAL_INPUT)
EXTERNAL_USER_ELF ?=
EXTERNAL_KERNEL_FEATURES ?=
EXTERNAL_BOOT_OPTIONS ?=
# Optional second durable program: runs after the worker with a read-only
# duplicate of the block handle, fed EXTERNAL_READER_INPUT.
EXTERNAL_READER_ELF ?=
EXTERNAL_READER_INPUT ?=
# Optional file server for `fsd` durable boots (DURABLE_OPTIONS=fsd): the
# only holder of the read-write block handle; the worker gets channels.
LOGD_FAULT ?= 0
SSH_TRANSPORT_ELF ?=
LOGD_ELF ?=
FILE_SERVER_ELF ?=
# Optional private inspector of the one read-only maintenance target
# (docs/hardware/IGNER-CONTAINMENT.md): init starts it once, in an `fsd`
# boot that published a target, before the worker.
MAINTENANCE_INSPECTOR_ELF ?=
# Dedicated first fixture import only; fixed ten-minute init allowance.
# Only a builder's explicit make argument enables it, never ambient state
# (including make -e). Other durable steps also clear it in the recipe.
ifneq ($(origin ABSD_FORMAT_IMPORT),command line)
override ABSD_FORMAT_IMPORT :=
endif
# A qualification boot's NIC-worker deadline in ticks (init's default is an
# hour); a served boot (DURABLE_OPTIONS="net fsd served") has none.
NET_WAIT_TICKS ?=
# 1 builds a dedicated enrollment image (docs/USERSPACE.md); empty otherwise.
ENROLL_STREAM ?=
# Broker mode (docs/BROKER.md): the workflow policy init embeds, and the
# programs it may start for the worker. Empty means no broker.
BROKER_POLICY ?=
OWNER_1_ELF ?=
OWNER_2_ELF ?=
OWNER_3_ELF ?=
OWNER_4_ELF ?=
EXTERNAL_LIVE_INPUT ?= $(EXTERNAL_INPUT)
EXTERNAL_LIVE_BYTE_ORACLE ?= $(EXTERNAL_LIVE_INPUT)
DURABLE_STEP ?= 0
# Extra boot options for a durable ISO, e.g. `net` to probe the NIC and
# hand it to the worker (docs/NETWORK.md).
DURABLE_OPTIONS ?=
# An image to carry as the Multiboot2 module `absd-block` (the RAM block
# device of a `block-module` boot, src/ram_block.rs); empty means none.
# Pair it with BLOCK_SELECT= so no disk selection rides along.
DURABLE_MODULE ?=
# The durable ISO's GRUB boot line: the durable-iso recipe writes exactly this
# expansion, and `make durable-boot-line` prints the same one. The platform's
# scripts/check-operator-boot-line.py uses that as a drift lint for this
# Makefile; the checks of built ISOs are authoritative.
DURABLE_BOOT_LINE = multiboot2 /boot/absd-kernel durable=$(DURABLE_STEP) $(DURABLE_OPTIONS) $(BLOCK_SELECT) dev-vm
# Read-only input for dedicated importer steps 1–3 (legacy plan) or 6 (batch).
ifneq ($(origin DURABLE_BATCH_INPUT),command line)
override DURABLE_BATCH_INPUT :=
endif
DURABLE_ISO = build/durable/absd-durable-$(DURABLE_STEP).iso
# QEMU's scratch NVMe controller serial. A kernel writes an NVMe namespace
# only when the boot option `nvme-write=` names its controller's serial, so
# test ISOs name this one and nothing else.
NVME_SERIAL := absd
# QEMU's scratch SATA disk serial: a kernel uses an AHCI disk only when
# `ahci-disk=` or `ahci-write=` names its IDENTIFY serial (src/ahci_block.rs).
AHCI_SERIAL := absd
# QEMU's scratch virtio-blk serial (GET_ID): `virtio-blk=` or
# `virtio-blk-write=` must name it (src/virtio_blk_pci.rs).
VIRTIO_SERIAL := absd
# Drive attachment for block-probe-test and the durable ISOs: `ata` (primary
# IDE master), `nvme` (one QEMU NVMe namespace) or `ahci` (one SATA disk on
# QEMU's ich9-ahci); `virtio` (one virtio-blk-pci disk, KVM q35 only) is for
# block-probe-test alone (scripts/durable-boot.sh has no virtio attach). The
# block syscalls are the same. BLOCK_SELECT is the boot option that selects
# the device writable.
BLOCK_DEVICE ?= ata
# No writable selector in an ordinary durable image. Only the explicit
# disposable NVMe fixture opts into the scratch controller below.
BLOCK_SELECT =
ifeq ($(BLOCK_DEVICE),nvme)
BLOCK_SELECT = nvme-write=$(NVME_SERIAL)
BLOCK_ATTACH = -drive if=none,id=nvm,file="$$image",format=raw -device nvme,serial=$(NVME_SERIAL),drive=nvm
BLOCK_IRQS = [0-9]*
else ifeq ($(BLOCK_DEVICE),ata)
BLOCK_ATTACH = -drive file="$$image",format=raw,if=ide,index=0
BLOCK_IRQS = [1-9][0-9]*
else ifeq ($(BLOCK_DEVICE),ahci)
BLOCK_ATTACH = -device ich9-ahci,id=ahci -drive if=none,id=sata,file="$$image",format=raw -device ide-hd,drive=sata,bus=ahci.0,serial=$(AHCI_SERIAL)
BLOCK_IRQS = [0-9]*
BLOCK_SELECT = ahci-write=$(AHCI_SERIAL)
else ifeq ($(BLOCK_DEVICE),virtio)
# #232: a modern-only virtio-blk disk. The driver arms DMA only inside the
# observed KVM-on-q35 envelope (dma_policy::VIRTIO_BLK), hence the machine
# and accelerator; under TCG it refuses by name and the boot has no device.
BLOCK_ATTACH = -machine q35 -accel kvm -drive if=none,id=vblk,file="$$image",format=raw -device virtio-blk-pci,drive=vblk,serial=$(VIRTIO_SERIAL),disable-legacy=on
BLOCK_IRQS = [0-9]*
BLOCK_SELECT = virtio-blk-write=$(VIRTIO_SERIAL)
else
$(error BLOCK_DEVICE must be ata, nvme, ahci or virtio)
endif

.PHONY: nic-cold-rx-measure durable-boot-line provenance-check provenance-full whole-ram-iso whole-ram-test machine-recover-iso machine-recover-test xhci-iso xhci-test net-iso net-test durable-iso durable-reader-test broker-test spawn-image-test elf-matrix-test disclosure-probe-test block-probe-iso block-probe-test nvme-iso nvme-test ahci-iso ahci-test framebuffer-iso framebuffer-test physical-build physical-iso physical-iso-test physical-iso-gate survey-iso survey-gate laptop-test laptop-matrix check user build iso fault-iso kernel-fault-iso shell-iso fuzz-iso external-build external-iso external-test external-live-iso external-live-test external-live-reject external-live-negative run shell fault-test kernel-fault-test shell-test fuzz-test smoke mutants debug clean

# The complete canonical verification, in the order HANDOFF.md lists it.
# Third-party material, licences and release obligations against the recorded
# baseline (docs/PROVENANCE.md). The first is fast and part of `check`; the
# second is for a distribution candidate.
provenance-check:
	python3 -I scripts/provenance.py check
	python3 -I scripts/test_provenance.py
	python3 -I scripts/test-oracle-optimization.py
	python3 -I scripts/test-runner-status.py
	python3 -I scripts/test-isolated-entrypoints.py
	python3 -I scripts/test-broker-case7.py --work target/broker-case7-host
	python3 -I scripts/test-broker-case7-guard.py

provenance-full:
	python3 -I scripts/provenance.py full --out build/provenance

.PHONY: check-all
check-all: check

.PHONY: time-census-check
time-census-check:
	python3 -I scripts/test-time-census.py

check:
	python3 -I scripts/provenance.py check
	python3 -I scripts/test-ahci-write-outcome.py
	python3 -I scripts/test-console-arm.py
	python3 -I scripts/test-console-peers.py
	python3 -I scripts/test-installed-lifecycle.py
	python3 -I scripts/test-installed-smp.py
	python3 -I scripts/test-amdvi-edu-timeout.py
	python3 -I scripts/test-broker-reclaim.py
	python3 -I scripts/test-served-stop-deadline.py
	python3 -I scripts/test-mwm-peer-retirement.py
	python3 -I scripts/test-sound-release-reset.py
	python3 -I scripts/test-xhci-recovery-clock.py
	python3 -I scripts/test-native-install-finish.py
	python3 -I scripts/test-igner-preflash.py
	python3 -I scripts/test-xhci-console-privacy.py
	python3 -I scripts/test-xhci-retained.py
	python3 -I scripts/test-xhci-event-trace.py
	python3 -I scripts/test-xhci-retirement-wiring.py
	python3 -I scripts/test-xhci-command-completion.py
	python3 -I scripts/test-served-finalizer-custody.py
	python3 -I scripts/test-external-abort-custody.py
	python3 -I scripts/test-mwm-retirement-follow-through.py
	$(MAKE) mwm-session-test
	python3 -I scripts/test-time-census.py
	python3 -I scripts/check-nvme-not-bound.py --self-test
	python3 -I scripts/check-xhci-unbound.py --self-test
	python3 -I scripts/check-nic-exit-stop.py --self-test
	python3 -I scripts/test-entry-ac.py --mutants
	python3 -I scripts/test-executable-memory-serial.py
	python3 -I scripts/test-runtime-memory-smp-order.py
	python3 -I scripts/test-runtime-memory-smp-placement.py
	python3 -I scripts/test-runtime-memory-smp-recipes.py
	python3 -I scripts/test-kernel-stack-frames.py
	$(MAKE) check-kernel-stack-frames
	python3 -I scripts/test-production-refusal.py
	python3 -I scripts/test-init-recovery-drain.py
	python3 -I scripts/test-service-append-refusal.py
	python3 -I scripts/test-service-append-refusal.py --mutants
	python3 -I scripts/test-broker-roles.py --mutants
	python3 -I scripts/test-smp-user-roles.py --mutants
	python3 -I scripts/test-frame-gate-contract.py --mutants
	python3 -I scripts/test_provenance.py
	python3 -I scripts/test-iommu-mutants-verdict.py
	python3 -I scripts/test-boot-mutant-verdict.py
	python3 -I scripts/test-rt-oracle.py docs/rt-mvp/run-1.serial.log
	python3 -I scripts/test-rt-class-oracle.py docs/rt-class/run-1.serial.log
	python3 -I scripts/test-modern-smp-oracle.py docs/modern-smp/scheduler-matrix-p01.serial.log
	python3 -I scripts/test-oracle-optimization.py
	python3 -I scripts/test-runner-status.py
	python3 -I scripts/test-isolated-entrypoints.py
	python3 -I scripts/test-ram-module.py
	python3 -I scripts/test-rust-build-flags.py
	python3 -I scripts/check-firmware-window.py --self-test
	$(MAKE) firmware-window-mutants
	python3 -I scripts/test-kernel-stack-estimate.py
	python3 -I scripts/test-boot-nx.py
	python3 -I scripts/test_boot_kernel.py
	python3 -I scripts/test_cargo_build_output.py
	python3 -I scripts/test-serial-tx.py
	python3 -I scripts/test-power-button-terminal-diagnostic.py --work target/power-button-terminal-host
	python3 -I scripts/test-e1000-handoff.py
	python3 -I scripts/test-smp-startup-drain.py
	python3 -I scripts/test-terminal-startup.py
	python3 -I scripts/test-keyboard-startup.py
	python3 -I scripts/test-civil-syscalls.py --work target/civil-syscalls-host --target-dir target/civil-syscalls-host-target
	python3 -I scripts/test-external-frame.py
	python3 -I scripts/test-worker-console-lines.py
	python3 -I scripts/test-logd-console.py
	python3 -I scripts/test-init-fsd-reap-drain.py
	python3 -I scripts/test-init-served-enrollment.py
	python3 -I scripts/test-logd-admission.py
	python3 -I scripts/test-init-profile.py
	python3 -I scripts/test-init-build-profile.py
	python3 -I scripts/test-physical-suite-gate.py
	python3 -I scripts/test-capacity-selftests.py
	python3 -I scripts/test-linux-l2-abi-gate.py
	$(MAKE) spawn-construction-host-test fsd-escrow-host-test fsd-preparing-host-test frame-peak-host-test
	$(MAKE) user-frame-class-host-test
	python3 -I scripts/test-smoke-accounting.py
	python3 -I scripts/test-capacity-oracles.py
	python3 -I scripts/test-machine-recover-oracle.py
	cargo run --example arm64_presentation
	$(MAKE) format-deadline-test
	$(MAKE) service-control-test
	$(MAKE) diagnostics-startup-test
	python3 -I scripts/test-observation-syscall.py
	python3 -I scripts/models/rt-fixture.py
	python3 -I scripts/models/smp-lifetime.py --self-test
	python3 -I scripts/models/xhci-irq.py --self-test
	python3 -I scripts/models/xhci-rearm.py --self-test
	python3 -I scripts/models/usb-keyboard.py --self-test
	python3 -I scripts/models/usb-recovery.py
	python3 -I scripts/xhci-observe.py --self-test
	python3 -I scripts/xhci-controller-test.py --self-test
	python3 -I scripts/usb-keyboard-test.py --self-test
	python3 -I scripts/usb-dual-controller-test.py --self-test
	python3 -I scripts/usb-keyboard-recovery-test.py --self-test
	python3 -I scripts/test-i219-info.py
	python3 -I scripts/check-nvme-probe-order.py --self-test
	python3 -I scripts/ahci-image-check.py --self-test
	python3 -I scripts/ahci-block-test.py --self-test
	python3 -I scripts/block-probe-commands.py --self-test
	python3 -I scripts/evidence-digest.py --self-test
	python3 -I scripts/amdvi-operator-smoke.py --self-test
	python3 -I scripts/amdvi-oracle-smoke.py --self-test
	python3 -I scripts/vtd-operator-smoke.py --self-test
	python3 -I scripts/test-vtd-runtime.py
	python3 -I scripts/test-vtd-observe.py
	sh scripts/test-session-bound-model.sh
	cargo test --workspace --exclude absd-user
	$(MAKE) pcm-stop-fixture-test
	$(MAKE) iommu-mutants
	$(MAKE) xhci-credit-mutants
	$(MAKE) xhci-slot-mutants
	$(MAKE) xhci-credit-privacy
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	$(MAKE) external-input-close-test
	$(MAKE) arm64-build
	$(MAKE) smoke
	$(MAKE) whole-ram-test
	$(MAKE) fault-test
	$(MAKE) kernel-fault-test
	$(MAKE) framebuffer-test
	$(MAKE) shell-test
	$(MAKE) fuzz-test
	$(MAKE) hostile-test
	$(MAKE) machine-recover-test
	$(MAKE) acpi-test
	$(MAKE) tsc-calibration-test
	$(MAKE) xhci-controller-test
	USB_KEYBOARD_CASES='keyboard msi absent console-test' $(MAKE) usb-keyboard-test
	USB_RECOVERY_CASES='cycles empty' $(MAKE) usb-keyboard-recovery-test
	USB_KEYBOARD_ROUTE=msi USB_RECOVERY_CASES='cycles' $(MAKE) usb-keyboard-recovery-test
	$(MAKE) debug
	@echo 'check: all canonical targets passed'

# Real startup encoder against the shared diagnostics wire vector; host only.
.PHONY: spawn-construction-host-test fsd-escrow-host-test fsd-preparing-host-test fsd-bootstrap-host-test frame-peak-host-test broker-roles-parity-test
# Pure host consumers use a fresh output root. Preserve failure inputs for
# diagnosis; successful foreground runs release only their own scratch.
# "User mappings never alias kernel-owned pages": the leaf walker over the
# real VM source, then the udev-experiment foreign mapper and delegated tag.
.PHONY: user-frame-class-host-test
user-frame-class-host-test:
	cargo run --example user_frame_class
	cargo run --example user_frame_class --features udev-experiment
	cargo test --lib --features udev-experiment udev_policy

# Run only in an admitted QEMU worker, with a no-target installer ISO.
.PHONY: protected-installer-console-test
protected-installer-console-test:
	@test -n "$(INSTALLER_TEST_ISO)" && test -n "$(INSTALLER_TEST_EVIDENCE)" || { echo 'set INSTALLER_TEST_ISO and INSTALLER_TEST_EVIDENCE'; exit 2; }
	python3 -B -I scripts/test-protected-installer-console.py "$(INSTALLER_TEST_ISO)" "$(INSTALLER_TEST_EVIDENCE)"

spawn-construction-host-test:
	@work=$$(mktemp -d /tmp/absd-staged-host.XXXXXX); \
	if python3 -B -I scripts/test-staged-spawn.py --work "$$work/run"; then rm -r "$$work"; else echo "host evidence: $$work"; exit 1; fi
fsd-escrow-host-test:
	@work=$$(mktemp -d /tmp/absd-escrow-host.XXXXXX); \
	if python3 -B -I scripts/test-fsd-end-fence.py --work "$$work/run" --mutants; then rm -r "$$work"; else echo "host evidence: $$work"; exit 1; fi
fsd-preparing-host-test:
	@work=$$(mktemp -d /tmp/absd-preparing-host.XXXXXX); \
	if python3 -B -I scripts/test-fsd-preparing.py --work "$$work/run"; then rm -r "$$work"; else echo "host evidence: $$work"; exit 1; fi
frame-peak-host-test:
	@work=$$(mktemp -d /tmp/absd-frame-peak-host.XXXXXX); \
	if python3 -B -I scripts/test-frame-peak.py --work "$$work/run"; then rm -r "$$work"; else echo "host evidence: $$work"; exit 1; fi
# Paired host fixtures use the platform source selected by prehandoff.py --platform.
ABSD_PLATFORM_SOURCE ?=
.PHONY: local-console-startup-host-test
local-console-startup-host-test:
	@test -n "$(ABSD_PLATFORM_SOURCE)" || { echo 'set ABSD_PLATFORM_SOURCE to the paired platform worktree'; exit 2; }
	python3 -I scripts/test-local-console-startup.py --platform "$(ABSD_PLATFORM_SOURCE)"

fsd-bootstrap-host-test:
	@test -n "$(ABSD_PLATFORM_SOURCE)" || { echo 'set ABSD_PLATFORM_SOURCE to the paired platform worktree'; exit 2; }
	@work=$$(mktemp -d /tmp/absd-bootstrap-host.XXXXXX); \
	if python3 -B -I scripts/test-fsd-issuer-bootstrap.py --platform "$(ABSD_PLATFORM_SOURCE)" --work "$$work/run" --mutants; then rm -r "$$work"; else echo "host evidence: $$work"; exit 1; fi
# Kernel and platform startup role numbers: unique on each side, equal by name.
broker-roles-parity-test:
	@test -n "$(ABSD_PLATFORM_SOURCE)" || { echo 'set ABSD_PLATFORM_SOURCE to the paired platform worktree'; exit 2; }
	python3 -B -I scripts/test-broker-roles.py --gate --platform "$(ABSD_PLATFORM_SOURCE)" --mutants

.PHONY: diagnostics-startup-test
diagnostics-startup-test:
	mkdir -p build/diagnostics-startup
	rustc --edition=2024 --crate-name absd_abi --crate-type=rlib abi/src/lib.rs -o build/diagnostics-startup/libabsd_abi.rlib
	rustc --edition=2024 --test --extern absd_abi=build/diagnostics-startup/libabsd_abi.rlib scripts/fixtures/diagnostics-startup.rs -o build/diagnostics-startup/test
	build/diagnostics-startup/test

# The PCM stop fixture's sequence against controlled completion timing
# (docs/NATIVE-PCM-EXPERIMENT.md). Host only; the module is plain Rust.
.PHONY: pcm-stop-fixture-test
pcm-stop-fixture-test:
	mkdir -p build/pcm-stop-fixture
	rustc --edition 2024 --test user/src/pcm_stop.rs -o build/pcm-stop-fixture/test
	build/pcm-stop-fixture/test

# File-level licensing metadata alone (docs/SOURCE-LICENSING.md). The
# provenance check runs it too; this target is for working on provenance.toml.
.PHONY: spdx-check
spdx-check:
	python3 -I scripts/spdx-check.py

user:
	sh scripts/build-user.sh build/user
	@for image in build/user/*.elf; do readelf -h -l "$$image" >/dev/null; done
	@echo 'user: static ELF64 programs built under build/user (cargo output in build/user/cargo)'

# The kernel is interrupted in ring 0 (boot timer test, controlled fault),
# so it must not keep data below RSP.
build:
	$(KERNEL_X86_RUSTC) -- $(KERNEL_X86_FLAGS)
	python3 -I scripts/check-firmware-window.py "$${CARGO_TARGET_DIR:-target}/debug/absd-kernel"

.PHONY: check-kernel-stack-frames
check-kernel-stack-frames:
	python3 -I scripts/check-kernel-stack-frames.py --readobj "$(LLVM_READOBJ)" \
		--allowlist budgets/kernel-stack-frame-allowlist.tsv -- \
		$(KERNEL_X86_RUSTC) -- $(KERNEL_X86_FLAGS)

# Advisory only: a lower bound on the syscall path's fixed kernel-stack
# frames in the linked kernel, with what it could not account for. Not a
# gate; the kernel's red-zone check is the enforcement.
.PHONY: kernel-stack-estimate
kernel-stack-estimate: build
	python3 -I scripts/kernel-stack-estimate.py --allowlist budgets/kernel-stack-allowlist.txt $(KERNEL)

.PHONY: init-headroom-check init-headroom-check-host-test hostile-kill-refusals-host-test
$(INIT_HEADROOM_CHECK_DIR)/build-script: build.rs build_identity.rs src/elf.rs src/frame_geometry.rs src/regions.rs abi/src/layout.rs
	mkdir -p $(INIT_HEADROOM_CHECK_DIR)
	rustc --edition=2024 build.rs -o $@
# The record parses and derives as external-build does (build.rs). Freshness
# is judged by the landing gate running scripts/check-init-headroom-identity.py
# under env -i PATH=/usr/bin:/bin, not under make (docs/INIT-HEADROOM-CHECK.md).
init-headroom-check: $(INIT_HEADROOM_CHECK_DIR)/build-script
	$(INIT_HEADROOM_CHECK_DIR)/build-script --check-served-init-headroom
init-headroom-check-host-test: $(INIT_HEADROOM_CHECK_DIR)/build-script
	python3 -B -I scripts/test-init-headroom-check.py $(INIT_HEADROOM_CHECK_DIR)/build-script
	python3 -B -I scripts/test-generate-init-headroom.py
	python3 -B -I scripts/test-init-headroom-identity.py
hostile-kill-refusals-host-test:
	python3 -B -I scripts/test-hostile-kill-refusals.py $(INIT_HEADROOM_CHECK_DIR)/hostile-kill

iso: build
	python3 -I scripts/check-init-profile.py --kernel production $(KERNEL)
	mkdir -p build/iso/boot/grub
	cp $(KERNEL) build/iso/boot/absd-kernel
	cp grub.cfg build/iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(ISO) build/iso

# The explicit test-init suite ISO (#185); production refuses `suite`.
.PHONY: suite-iso
suite-iso: fpu-build
	python3 -I scripts/check-init-profile.py --kernel test $(SUITE_KERNEL)
	mkdir -p build/suite-iso/boot/grub
	cp $(SUITE_KERNEL) build/suite-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD suite (test-init)" {' '  multiboot2 /boot/absd-kernel suite dev-vm' '  boot' '}' > build/suite-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(SUITE_ISO) build/suite-iso

run: suite-iso
	@set -eu; status=0; \
	$(QEMU) -cdrom $(SUITE_ISO) -display none -serial stdio -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 || status=$$?; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi

# Clock 6a (docs/clock-contract-20261015 §6a): the TIMER CALIBRATION line
# under TCG, its invtsc flip, and the interrupts-off stall control that must
# widen the spread (scripts/tsc-calibration-check.py).
tsc-stall-iso: fpu-build
	mkdir -p build/tsc-stall-iso/boot/grub
	cp $(SUITE_KERNEL) build/tsc-stall-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD tsc calibration stall" {' '  multiboot2 /boot/absd-kernel tsc-calibration-stall dev-vm' '  boot' '}' > build/tsc-stall-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-tsc-stall.iso build/tsc-stall-iso

.PHONY: tsc-calibration-test
tsc-calibration-test: suite-iso tsc-stall-iso
	python3 -I scripts/tsc-calibration-check.py --iso $(SUITE_ISO) --stall-iso build/absd-tsc-stall.iso --work build/tsc-calibration --qemu "$(QEMU)"
# The KVM-only controls (needs /dev/kvm): the invtsc flip on model host and
# the KVM-vs-TCG comparison under host load (scripts/tsc-calibration-compare.py).
.PHONY: tsc-calibration-kvm-test
tsc-calibration-kvm-test: suite-iso tsc-stall-iso
	@test -r /dev/kvm -a -w /dev/kvm || { echo 'tsc-calibration-kvm-test: needs KVM (/dev/kvm)' >&2; exit 1; }
	python3 -I scripts/tsc-calibration-check.py --kvm --iso $(SUITE_ISO) --stall-iso build/absd-tsc-stall.iso --work build/tsc-calibration-kvm --qemu "$(QEMU)"
	python3 -I scripts/tsc-calibration-compare.py --iso $(SUITE_ISO) --work build/tsc-calibration-compare --qemu "$(QEMU)"

fault-iso: fpu-build
	mkdir -p build/fault-iso/boot/grub
	cp $(SUITE_KERNEL) build/fault-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD fault test" {' '  multiboot2 /boot/absd-kernel fault-test dev-vm' '  boot' '}' > build/fault-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-fault.iso build/fault-iso

fault-test: fault-iso
	@set -eu; output="build/fault.serial.log"; rm -f "$$output"; status=0; \
	$(QEMU) -cdrom build/absd-fault.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 || status=$$?; \
	grep -qx 'PAGE FAULT OK' $$output; grep -qx 'PROCESS FAULT ISOLATION OK' $$output; \
	grep -qx 'ABSD BOOT OK' $$output; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi

kernel-fault-iso: build
	mkdir -p build/kernel-fault-iso/boot/grub
	cp $(KERNEL) build/kernel-fault-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD kernel fault test" {' '  multiboot2 /boot/absd-kernel kernel-fault-test dev-vm' '  boot' '}' > build/kernel-fault-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-kernel-fault.iso build/kernel-fault-iso

# An unarmed ring-0 page fault must be reported and stop QEMU through
# exit_qemu(2), which the debug-exit device surfaces as status 11; it must
# never be recovered from or ignored.
kernel-fault-test: kernel-fault-iso
	@set -eu; output="build/kernel-fault.serial.log"; rm -f "$$output"; status=0; \
	$(QEMU) -cdrom build/absd-kernel-fault.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 || status=$$?; \
	grep -qx 'KERNEL FAULT TEST' $$output; \
	grep -q '^KERNEL FAULT vector=14 error=0x[0-9a-f]* rip=0x[0-9a-f]* cr2=0x0000400000000000$$' $$output; \
	if grep -q 'KERNEL FAULT NOT REPORTED' $$output; then echo "kernel-fault-test: unexpected output matching 'KERNEL FAULT NOT REPORTED' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 11 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'kernel-fault-test: unarmed kernel page fault reported'

framebuffer-iso: build
	mkdir -p build/framebuffer-iso/boot/grub
	cp $(KERNEL) build/framebuffer-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD framebuffer postmortem" {' '  multiboot2 /boot/absd-kernel kernel-fault-test console-diag halt-on-exit dev-vm' '  boot' '}' > build/framebuffer-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-framebuffer.iso build/framebuffer-iso

# The kernel-fault boot again, halting instead of exiting as a machine
# without the debug-exit device would. The host screendumps QEMU's display
# and requires every pixel of the screen to match its own rendering of the
# serial stream, including the fault report and halt notice in the failure
# colours (scripts/framebuffer-check.py).
framebuffer-test: framebuffer-iso
	@set -eu; output="build/framebuffer.serial.log"; \
	python3 -I scripts/framebuffer-check.py --iso build/absd-framebuffer.iso --serial "$$output" --screen build/framebuffer.ppm --until 'KERNEL FAULT vector=14' --halt-code 2; \
	grep -q '^FRAMEBUFFER CONSOLE OK width=[0-9]* height=[0-9]* ' "$$output"; \
	grep -q '^KERNEL FAULT vector=14 ' "$$output"; \
	echo 'framebuffer-test: screen matches the serial stream (build/framebuffer.ppm)'

# GRUB removes these ranges from the memory map it passes (cutmem, given in
# KiB: GRUB parses its numbers as 32-bit before the suffix), so every
# whole-RAM boot also has holes above 4 GiB with edges that are not 2 MiB
# aligned. They lie inside the high RAM of every case below.
WHOLE_RAM_CUTS := 0x140003000-0x140505000 0x161234000-0x161235000

whole-ram-iso: fpu-build
	mkdir -p build/whole-ram-iso/boot/grub
	cp $(SUITE_KERNEL) build/whole-ram-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' $(foreach cut,$(WHOLE_RAM_CUTS),"cutmem $$(($(word 1,$(subst -, ,$(cut)))/1024))K $$(($(word 2,$(subst -, ,$(cut)))/1024))K") 'menuentry "ABSD whole RAM" {' '  multiboot2 /boot/absd-kernel whole-ram-test dev-vm' '  boot' '}' > build/whole-ram-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-whole-ram.iso build/whole-ram-iso

# Whole-RAM frame tracking (docs/x86-whole-ram-20261015), under TCG: q35 with
# 4 and 8 GiB (RAM on both sides of the PCI hole), and i440fx with 6 GiB and
# low RAM ending at 0xbfe01000, so the low row's end above 1 GiB and the high
# row's end above 4 GiB are both unaligned. The kernel discloses the map, its
# reservations and what it tracks; the host oracle derives the reservations
# from the kernel ELF and its own plan and recomputes every count. The kernel
# then allocates every free frame, writes one per 2 MiB page through the
# direct map, frees them all, and runs the userspace suite with every frame
# below 4 GiB held.
whole-ram-test: whole-ram-iso
	@set -eu; for case in q35:4G q35:8G pc,max-ram-below-4g=0xbfe01000:6G; do \
	  machine=$${case%:*}; ram=$${case##*:}; name=$$(echo "$$machine-$$ram" | tr ',=' '--'); \
	  output="build/whole-ram-$$name.serial.log"; rm -f "$$output"; status=0; \
	  timeout 600s $(QEMU) -machine "$$machine" -m $$ram -cdrom build/absd-whole-ram.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	  if [ "$$status" -ne 3 ]; then echo "whole-ram-test: unexpected QEMU exit $$status for $$case ($$output)" >&2; exit 1; fi; \
	  python3 -I scripts/whole-ram-check.py --ram "$$ram" --kernel build/whole-ram-iso/boot/absd-kernel --fragmented $(foreach cut,$(WHOLE_RAM_CUTS),--cut $(cut)) "$$output"; \
	done; \
	echo 'whole-ram-test: three maps tracked, allocated above 4 GiB, freed exactly (build/whole-ram-*.serial.log)'

# Interactive shell on this terminal; type `quit` to end the session.
shell: shell-iso
	$(QEMU) -cdrom build/absd-shell.iso -display none -serial stdio -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 || true

fuzz-iso: fpu-build
	python3 -I scripts/check-init-profile.py --kernel test build/fpu/target/debug/absd-kernel
	mkdir -p build/fuzz-iso/boot/grub
	cp build/fpu/target/debug/absd-kernel build/fuzz-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD fuzz" {' '  multiboot2 /boot/absd-kernel fuzz dev-vm' '  boot' '}' > build/fuzz-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-fuzz.iso build/fuzz-iso

# Thousands of random syscalls from ring 3: the kernel must refuse or serve
# each, keep running, and have reclaimed everything when the fuzzer exits.
fuzz-test: fuzz-iso
	@set -eu; output="build/fuzz.serial.log"; rm -f "$$output"; status=0; \
	$(QEMU) -cdrom build/absd-fuzz.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 || status=$$?; \
	grep -qx 'USER INIT STARTED' $$output; grep -qx 'INIT SPAWN OK' $$output; \
	grep -qx 'SPAWN HANDLE FUZZ OK' $$output; grep -qx 'RIGHTS CHAIN FUZZ OK' $$output; \
	grep -q '^fuzz: [0-9]* rounds, [0-9]* served, [0-9]* refused$$' $$output; \
	grep -qx 'INIT REAP OK' $$output; grep -qx 'USERSPACE BOOTSTRAP OK' $$output; \
	grep -q '^FUZZ status=0 frames=0 ' $$output; \
	grep -qx 'FUZZ OK' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	if grep -q 'PANIC\|KERNEL FAULT' $$output; then echo "fuzz-test: unexpected output matching 'PANIC\|KERNEL FAULT' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'fuzz-test: random syscall boot survived (build/fuzz.serial.log)'

hostile-iso: fpu-build
	python3 -I scripts/check-init-profile.py --kernel test build/fpu/target/debug/absd-kernel
	mkdir -p build/hostile-iso/boot/grub
	cp build/fpu/target/debug/absd-kernel build/hostile-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD hostile" {' '  multiboot2 /boot/absd-kernel hostile dev-vm' '  boot' '}' > build/hostile-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-hostile.iso build/hostile-iso

# The hostile-userspace qualification boot (docs/HOSTILE-USERSPACE.md): every
# case must be contained, both witnesses must finish, the kernel must reclaim
# everything, and the boot must end on its own before the timeout — a kernel
# hang or a `KERNEL FAULT` fails the target instead of hanging make.
hostile-test: hostile-iso
	@set -eu; output="build/hostile.serial.log"; rm -f "$$output"; status=0; \
	timeout 60s $(QEMU) -cdrom build/absd-hostile.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	grep -qx 'USER INIT STARTED' $$output; \
	grep -qx 'hostile: sys abuse done refused=100000' $$output; \
	grep -qx 'HOSTILE SYS ABUSE OK' $$output; \
	for case in 'read-supervisor target=0x0000000000100000' 'write-supervisor target=0x0000000000100000' 'exec-supervisor target=0x0000000000100000' 'exec-nx-heap' 'write-text' 'read-null target=0x0000000000000000' 'read-gap target=0x0000008100000000' 'divide-zero' 'io-instruction' 'lidt' 'int3' 'noncanonical'; do \
	  grep -q "^hostile: case $$case" $$output; \
	done; \
	for ok in 'READ SUPERVISOR' 'WRITE SUPERVISOR' 'EXEC SUPERVISOR' 'EXEC NX HEAP' 'WRITE TEXT' 'READ NULL SUPERVISOR' 'READ GAP' 'DIVIDE ZERO' 'IO INSTRUCTION' 'LIDT' 'INT3' 'NONCANONICAL'; do \
	  grep -qx "HOSTILE $$ok OK" $$output; \
	done; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x0000000000100000 error=0x0000000000000005$$' $$output; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x0000000000100000 error=0x0000000000000007$$' $$output; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x0000000000100000 error=0x0000000000000015$$' $$output; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x0000000000000000 error=0x0000000000000005$$' $$output; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x0000008100000000 error=0x0000000000000004$$' $$output; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x8000000000000000 error=0x0000000000000005$$' $$output; \
	test "$$(grep -c '^USER FAULT pid=[0-9]* vector=0 ' $$output)" -eq 35; \
	test "$$(grep -c '^USER FAULT pid=[0-9]* vector=13 ' $$output)" -eq 3; \
	grep -q '^USER FAULT pid=[0-9]* vector=13 address=0x[0-9a-f]* error=0x000000000000001a$$' $$output; \
	nx_target=$$(sed -n 's/^hostile: case exec-nx-heap target=0x\([0-9a-f]*\)$$/\1/p' $$output); \
	test -n "$$nx_target"; \
	grep -q "^USER FAULT pid=[0-9]* vector=14 address=0x$$nx_target error=0x0000000000000015$$" $$output; \
	text_target=$$(sed -n 's/^hostile: case write-text target=0x\([0-9a-f]*\)$$/\1/p' $$output); \
	test -n "$$text_target"; \
	grep -q "^USER FAULT pid=[0-9]* vector=14 address=0x$$text_target error=0x0000000000000007$$" $$output; \
	grep -qx 'HOSTILE CRASH CYCLES OK' $$output; \
	grep -qx 'HOSTILE FLOOD WITNESS OK' $$output; \
	grep -qx 'hostile: state handles done' $$output; \
	capacity=$$(python3 -I scripts/kernel_capacities.py MAX_PROCESS_SLOTS); \
	occupants=$$(python3 -I scripts/kernel_capacities.py HOSTILE_FORK_BOMB_OCCUPANTS); \
	other_kills=$$(python3 -I scripts/kernel_capacities.py HOSTILE_NON_BOMB_KILLS); \
	bomb=$$((capacity - occupants)); kills=$$((bomb + other_kills)); \
	grep -qx "hostile: fork bomb spawned=$$bomb capacity=$$capacity occupied=$$occupants" $$output; \
	grep -qx 'hostile: heap window filled pages=196608' $$output; \
	grep -qx 'hostile: vm churn cycles=512' $$output; \
	grep -qx 'hostile: case kill-mapped pages=96' $$output; \
	grep -qx 'hostile: cells filled=32' $$output; \
	grep -qx 'hostile: pipes filled=127 limit=handles' $$output; \
	grep -qx 'hostile: churn cycles=200' $$output; \
	grep -q '^hostile: case exit-mapped' $$output; \
	grep -q '^hostile: case exit-with-child-and-pipe' $$output; \
	for ok in 'STATE HANDLES' 'STATE LIFECYCLE' 'STATE VM' 'STATE OBJECTS' 'STATE CHURN'; do \
	  grep -qx "HOSTILE $$ok OK" $$output; \
	done; \
	test "$$(grep -c '^USER KILLED ' $$output)" -eq "$$kills"; \
	grep -qx 'HOSTILE WITNESS OK' $$output; \
	test "$$(grep -cx 'user-B: hello from ELF userspace' $$output)" -eq 2; \
	grep -q '^HOSTILE status=0 frames=0 faults=46 kills='"$$kills"' preempts=[1-9][0-9]* refused unknown=1[0-9][0-9][0-9][0-9][0-9][0-9]* pointer=19 handle=58 wait=2 spawn=1 map=12 cell=1 pipe=0 timeouts=2$$' $$output; \
	grep -qx 'HOSTILE OK' $$output; grep -qx 'ABSD BOOT OK' $$output; grep -qx 'USERSPACE BOOTSTRAP OK' $$output; \
	if grep -q 'PANIC\|KERNEL FAULT' $$output; then echo "hostile-test: unexpected output matching 'PANIC\|KERNEL FAULT' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'hostile-test: hostile userspace contained (build/hostile.serial.log)'

external-build:
	@set -eu; test -f "$(EXTERNAL_INPUT)"; test -f "$(EXTERNAL_EXPECTED)"; \
	override="$(EXTERNAL_USER_ELF)"; \
	if [ -n "$$override" ]; then test -f "$$override"; fi; \
	reader="$(EXTERNAL_READER_ELF)"; reader_input="$(EXTERNAL_READER_INPUT)"; \
	if [ -n "$$reader" ]; then test -f "$$reader"; test -f "$$reader_input"; reader_input=$$(realpath "$$reader_input"); fi; \
	ABSD_EXTERNAL_INPUT="$(if $(ENROLL_STREAM),,$(abspath $(EXTERNAL_INPUT)))" \
	ABSD_EXTERNAL_READER_ELF="$$reader" ABSD_EXTERNAL_READER_INPUT="$$reader_input" \
	ABSD_BROKER_POLICY="$(if $(BROKER_POLICY),$(abspath $(BROKER_POLICY)))" \
	ABSD_FILE_SERVER_ELF="$(if $(FILE_SERVER_ELF),$(abspath $(FILE_SERVER_ELF)))" \
	ABSD_SSH_TRANSPORT_ELF="$(if $(SSH_TRANSPORT_ELF),$(abspath $(SSH_TRANSPORT_ELF)))" \
	ABSD_LOGD_ELF="$(if $(LOGD_ELF),$(abspath $(LOGD_ELF)))" \
	ABSD_LOGD_FAULT="$(LOGD_FAULT)" \
	ABSD_MAINTENANCE_INSPECTOR_ELF="$(if $(MAINTENANCE_INSPECTOR_ELF),$(abspath $(MAINTENANCE_INSPECTOR_ELF)))" \
	ABSD_FORMAT_IMPORT="$(if $(filter 1,$(DURABLE_STEP)),$(ABSD_FORMAT_IMPORT))" \
	ABSD_NET_WAIT_TICKS="$(NET_WAIT_TICKS)" ABSD_ENROLL_STREAM="$(ENROLL_STREAM)" \
	ABSD_OWNER_1_ELF="$(if $(OWNER_1_ELF),$(abspath $(OWNER_1_ELF)))" ABSD_OWNER_2_ELF="$(if $(OWNER_2_ELF),$(abspath $(OWNER_2_ELF)))" \
	ABSD_OWNER_3_ELF="$(if $(OWNER_3_ELF),$(abspath $(OWNER_3_ELF)))" ABSD_OWNER_4_ELF="$(if $(OWNER_4_ELF),$(abspath $(OWNER_4_ELF)))" \
	ABSD_EXTERNAL_USER_ELF="$$override" CARGO_TARGET_DIR="$(EXTERNAL_TARGET)" \
	$(KERNEL_CARGO) rustc --bin absd-kernel $(if $(EXTERNAL_KERNEL_FEATURES),--features $(EXTERNAL_KERNEL_FEATURES)) -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
	python3 -I scripts/check-firmware-window.py "$(EXTERNAL_KERNEL)"

linux-l2-artifacts:
	ABSD_USER_LINUX_L2=1 sh scripts/build-user.sh build/linux-l2/user
	python3 -I scripts/carry-restricted-input.py carry build/linux-l2/user/linux_l2_musl.elf
	$(if $(ABSD_LINUX_L2_BUSYBOX),python3 -I scripts/carry-restricted-input.py carry build/linux-l2/user/linux_l2.elf)

linux-l2-iso-check:
	$(if $(ABSD_LINUX_L2_BUSYBOX),$(MAKE) linux-l2-artifacts)
	$(if $(ABSD_LINUX_L2_BUSYBOX),python3 -I scripts/carry-restricted-input.py carry $(ISO))

external-iso: external-build
	mkdir -p build/external/iso/boot/grub
	cp $(EXTERNAL_KERNEL) build/external/iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD external workload" {' '  multiboot2 /boot/absd-kernel external $(EXTERNAL_BOOT_OPTIONS) dev-vm' '  boot' '}' > build/external/iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-external.iso build/external/iso
	$(MAKE) --no-print-directory linux-l2-iso-check ISO=build/absd-external.iso

.PHONY: mwm-build mwm-demo-iso mwm-fault-iso mwm-protocol-test
mwm-protocol-test:
	mkdir -p build/mwm-tests
	rustc --edition 2024 --test -D warnings user/src/mwm_protocol_tests.rs -o build/mwm-tests/protocol
	build/mwm-tests/protocol
	rustc --edition 2024 --test -D warnings user/src/mwm_coordinator_tests.rs -o build/mwm-tests/coordinator
	build/mwm-tests/coordinator --test-threads=1

mwm-build:
	ABSD_USER_MWM=1 sh scripts/build-user.sh build/mwm/user
	ABSD_EXTERNAL_USER_ELF="$(CURDIR)/build/mwm/user/mwm.elf" CARGO_TARGET_DIR="$(CURDIR)/build/mwm/target" \
	$(KERNEL_CARGO) rustc --bin absd-kernel --features mwm-experiment -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
	@set -eu; set -- build/mwm/target/debug/build/absd-kernel-*/out/init.elf; test "$$#" -eq 1; test -f "$$1"; \
	sha256sum build/mwm/user/mwm.elf "$$1" build/mwm/target/debug/absd-kernel > build/mwm/source.sha256

mwm-demo-iso: mwm-build
	mkdir -p build/mwm/demo/iso/boot/grub
	cp build/mwm/target/debug/absd-kernel build/mwm/demo/iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD MWM demo" {' '  multiboot2 /boot/absd-kernel mwm-demo console-diag halt-on-exit dev-vm' '  boot' '}' > build/mwm/demo/iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/mwm/demo.iso build/mwm/demo/iso
	@set -eu; set -- build/mwm/target/debug/build/absd-kernel-*/out/init.elf; test "$$#" -eq 1; \
	sha256sum build/mwm/user/mwm.elf "$$1" build/mwm/target/debug/absd-kernel build/mwm/demo.iso > build/mwm/demo.sha256

mwm-fault-iso: mwm-build
	mkdir -p build/mwm/fault/iso/boot/grub
	cp build/mwm/target/debug/absd-kernel build/mwm/fault/iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD MWM fault fixture" {' '  multiboot2 /boot/absd-kernel mwm-demo mwm-fault console-diag halt-on-exit dev-vm' '  boot' '}' > build/mwm/fault/iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/mwm/fault.iso build/mwm/fault/iso
	@set -eu; set -- build/mwm/target/debug/build/absd-kernel-*/out/init.elf; test "$$#" -eq 1; \
	sha256sum build/mwm/user/mwm.elf "$$1" build/mwm/target/debug/absd-kernel build/mwm/fault.iso > build/mwm/fault.sha256

# Opt-in generic integration boot. It is intentionally not a dependency of
# `check`; callers may replace only the multi-start workload ELF and input.
.PHONY: linux-l1-host-test linux-l1-test
linux-l1-host-test:
	python3 -I scripts/test-linux-l1-host.py tests/fixtures/linux-l1
	python3 -I scripts/test-linux-l1-host-contract.py

linux-l1-test: EXTERNAL_INPUT := $(CURDIR)/tests/fixtures/linux-l1/input.txt
linux-l1-test: EXTERNAL_EXPECTED := $(CURDIR)/tests/fixtures/linux-l1/expected.txt
linux-l1-test: EXTERNAL_KERNEL_FEATURES := linux-l1
linux-l1-test: linux-l1-host-test external-test
	python3 -I scripts/test-linux-l1-host.py tests/fixtures/linux-l1 --embedded $(EXTERNAL_TARGET)/debug/build/absd-kernel-*/out/cargo/x86_64-unknown-linux-gnu/release/build/absd-user-*/out/linux_l1.elf

# Low-base address spaces (docs/LOW-REGION.md): the #155 F1 regression.
.PHONY: low-region-host-test low-region-test
low-region-host-test:
	python3 -I scripts/test-low-region-fixture.py
	cargo run --example low_region_vm --features low-region
	cargo test --lib --features low-region low_addresses_need_the_explicit_supervised_low_base_version

low-region-test: low-region-host-test
	ABSD_USER_LOW_REGION=1 sh scripts/build-user.sh build/low-region/user
	printf '%s\n' 'LOW REGION NATIVE OK children=2 overwritten=\[0x100000,0x1400000\) ticks=[0-9]+ frames=exact' > build/low-region/expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/low-region/user/low_region.elf)" EXTERNAL_EXPECTED="$(abspath build/low-region/expected)" EXTERNAL_EXPECTED_MODE=regex EXTERNAL_KERNEL_FEATURES=low-region,spawn-image-rollback-test

# Foreign wire version 3 (docs/FOREIGN-WIRE.md).
.PHONY: foreign-v3-test
foreign-v3-test:
	python3 -I scripts/test-low-region-fixture.py
	cargo test -p absd-abi foreign
	cargo test --lib --features linux-l1 foreign::
	ABSD_USER_LOW_REGION=1 sh scripts/build-user.sh build/low-region/user
	printf '%s\n' 'FOREIGN V3 NATIVE OK requests=5 forwarded=4,60,231,1 wrong_replies=refused carry=clear,set rdx=set,kept restart=reissued end=42 copy=8192,refusals=6,late_pages=atomic,retry=both,stale supervisor_loss=ended,ended-runnable frames=exact' > build/low-region/foreign-v3-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/low-region/user/foreign_v3.elf)" EXTERNAL_EXPECTED="$(abspath build/low-region/foreign-v3-expected)" EXTERNAL_KERNEL_FEATURES=low-region,spawn-image-rollback-test

.PHONY: foreign-bound-test
foreign-bound-test:
	python3 -I scripts/check-foreign-bound-serial.py --self-test
	ABSD_USER_LOW_REGION=1 sh scripts/build-user.sh build/low-region/user
	: > build/low-region/empty-input
	printf '%s\n' 'FOREIGN BOUND CHILD pid=[0-9]+ incarnation=[0-9]+' 'FOREIGN BOUND NATIVE OK' > build/low-region/foreign-bound-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/low-region/user/foreign_bound.elf)" EXTERNAL_INPUT="$(abspath build/low-region/empty-input)" EXTERNAL_EXPECTED="$(abspath build/low-region/foreign-bound-expected)" EXTERNAL_EXPECTED_MODE=regex EXTERNAL_KERNEL_FEATURES=low-region,spawn-image-rollback-test
	python3 -I scripts/check-foreign-bound-serial.py build/external.serial.log

# An unmodified static FreeBSD executable (docs/FREEBSD.md). Needs RDRAND
# in the guest: run QEMU with a CPU model that has it.
.PHONY: freebsd-sha256-test
freebsd-sha256-test:
	python3 -I scripts/test-freebsd-fixture.py
	ABSD_USER_LOW_REGION=1 sh scripts/build-user.sh build/low-region/user
	printf '%s\n' 'SHA256 \(/input.bin\) = 06b7bbfb7824aa03382051691630eb26de85102d1b08a81e907ec0744cd8a286' 'SHA256 \(/input.bin\) = 06b7bbfb7824aa03382051691630eb26de85102d1b08a81e907ec0744cd8a286' 'FREEBSD SHA256 NATIVE OK image=freebsd-15.1-static requests=[0-9]+ unanswered=0 frames=exact' > build/low-region/freebsd-sha256-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/low-region/user/freebsd_sha256.elf)" EXTERNAL_EXPECTED="$(abspath build/low-region/freebsd-sha256-expected)" EXTERNAL_EXPECTED_MODE=regex EXTERNAL_KERNEL_FEATURES=low-region,spawn-image-rollback-test

.PHONY: linux-l2-host-test linux-l2-declared-test
linux-l2-host-test:
	python3 -I scripts/test-linux-l2-host.py build/linux-l2/host
	python3 -I scripts/test-linux-l2-host-contract.py
	python3 -I scripts/check-foreign-bound-serial.py --self-test
	python3 -I scripts/test-linux-l2-abi-gate.py
	python3 scripts/test_restricted_input.py
	cargo test -p absd-abi declared_image
	cargo test -p absd-user linux_elf
	ABSD_DECLARED_IMAGE_FIXTURE="$(abspath build/linux-l2/host/declared_image)" cargo test -p absd-user assembled_declared_fixture -- --ignored
	cargo test -p absd-user linux_stack
	cargo test -p absd-user linux_syscalls
	cargo test -p absd-user sendfile_rejects_writable_only_without_reading_or_advancing
	cargo test -p absd-user console_write_count_crosses_the_kernel_ceiling_and_keeps_short_counts
	cargo test -p absd-user random::tests
	cargo test -p absd-kernel declared_image
	cargo test -p absd-kernel --features frame-admission-core declared_image
	cargo test -p absd-kernel --features low-region,frame-admission-v0 accounted_reservation_charges_shared_tables_and_unbacked_regions_exactly
	cargo test --example l2_region_back --features frame-admission-core
	cargo test -p absd-kernel regions_tests::back_
	cargo run --example l2_region_back --features vm-read-count | grep -x 'L2 REGION BACK HOST OK placement=history-only search=page-by-page-equal rollback=exact reads=counted'
	cargo test -p absd-kernel thread_pointer
	cargo test -p absd-kernel injection

linux-l2-declared-test: linux-l2-host-test
	ABSD_USER_LINUX_L2=1 sh scripts/build-user.sh build/linux-l2/user
	printf '%s\n' 'DECLARED IMAGE NATIVE OK regions=9,16 rollback=exact tp=isolated tp_pairs=1024 tp_ticks=[0-9]+ tp_per_op=[0-9]+ memory_pairs=1024 memory_ticks=[0-9]+ memory_per_op=[0-9]+' > build/linux-l2/expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/linux-l2/user/linux_l2_declared.elf)" EXTERNAL_EXPECTED="$(abspath build/linux-l2/expected)" EXTERNAL_EXPECTED_MODE=regex EXTERNAL_KERNEL_FEATURES=linux-l1,spawn-image-rollback-test

linux-l2-transfer-test: linux-l2-host-test
	ABSD_USER_LINUX_L2=1 sh scripts/build-user.sh build/linux-l2/user
	printf '%s\n' 'TRANSFER NATIVE OK requests=10 stale=atomic duplicate=refused controller_loss=ended sendfile=40 write_errors=EPIPE controller_spin=ended' > build/linux-l2/transfer-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/linux-l2/user/linux_l2_transfer.elf)" EXTERNAL_EXPECTED="$(abspath build/linux-l2/transfer-expected)" EXTERNAL_KERNEL_FEATURES=linux-l1,spawn-image-rollback-test
	test "$$(grep -c 'FOREIGN END .*cause=supervisor-lost' build/external.serial.log)" -eq 3
	test "$$(grep 'FOREIGN END .*cause=supervisor-lost' build/external.serial.log | sed -E 's/.*pid=([0-9]+) incarnation=([0-9]+).*/\1:\2/' | sort -u | wc -l)" -eq 3

linux-l2-musl-test: linux-l2-host-test
	ABSD_USER_LINUX_L2=1 sh scripts/build-user.sh build/linux-l2/user
	printf '%s\n' 'MUSL STARTUP OK' 'MUSL STARTUP OK' 'MUSL NATIVE OK random_a=[0-9]+ random_b=[0-9]+' > build/linux-l2/musl-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/linux-l2/user/linux_l2_musl.elf)" EXTERNAL_EXPECTED="$(abspath build/linux-l2/musl-expected)" EXTERNAL_EXPECTED_MODE=regex EXTERNAL_KERNEL_FEATURES=linux-l1,spawn-image-rollback-test

.PHONY: linux-l2-bulk-test
linux-l2-bulk-test: linux-l2-host-test
	ABSD_USER_LINUX_L2=1 sh scripts/build-user.sh build/linux-l2/user
	: > build/linux-l2/empty-input
	python3 -I scripts/write-linux-l2-bulk-expected.py build/linux-l2/bulk-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/linux-l2/user/linux_l2_bulk.elf)" EXTERNAL_INPUT="$(abspath build/linux-l2/empty-input)" EXTERNAL_EXPECTED="$(abspath build/linux-l2/bulk-expected)" EXTERNAL_KERNEL_FEATURES=linux-l1,spawn-image-rollback-test

linux-l2-busybox-test: export ABSD_LINUX_L2_BUSYBOX ?= $(CURDIR)/build/linux-l2/input/busybox
linux-l2-busybox-test: linux-l2-host-test
	ABSD_LINUX_L2_BUSYBOX="$(ABSD_LINUX_L2_BUSYBOX)" $(MAKE) --no-print-directory linux-l2-artifacts
	printf '%s\n' 'LINUX L2 OK' > build/linux-l2/busybox-expected
	cat tests/fixtures/linux-l2/granted.txt >> build/linux-l2/busybox-expected
	printf '%s\n' "cat: can't open 'absd-fixture-does-not-exist': No such file or directory" 'cat: write error: No space left on device' '/' '67 granted.txt' 'ABSD Linux L2 Alpine BusyBox granted input.' '34b730bd479f540229156606b28461e95bb9241e4439a78843afd125a262a675  granted.txt' 'two.txt' '/one' 'PATH=/usr/bin:/bin' 'L2 printf' 'Linux' 'Linux absd 0.0.0-absd ABSD Linux L2 development personality x86_64 Linux' 'LINUX L2 TRUE OK' 'LINUX L2 OK' 'LINUX L2 ECHO OK' >> build/linux-l2/busybox-expected
	cat tests/fixtures/linux-l2/granted.txt >> build/linux-l2/busybox-expected
	printf '%s\n' 'LINUX L2 CAT OK' "cat: can't open 'absd-fixture-does-not-exist': No such file or directory" 'LINUX L2 CAT MISSING OK' 'cat: write error: No space left on device' 'LINUX L2 CAT FULL OK' '/' 'LINUX L2 PWD OK' '67 granted.txt' 'LINUX L2 WC OK' 'ABSD Linux L2 Alpine BusyBox granted input.' 'LINUX L2 HEAD OK' '34b730bd479f540229156606b28461e95bb9241e4439a78843afd125a262a675  granted.txt' 'LINUX L2 SHA256SUM OK' 'two.txt' 'LINUX L2 BASENAME OK' '/one' 'LINUX L2 DIRNAME OK' 'PATH=/usr/bin:/bin' 'LINUX L2 ENV OK' 'L2 printf' 'LINUX L2 PRINTF OK' 'Linux' 'LINUX L2 UNAME OK' 'Linux absd 0.0.0-absd ABSD Linux L2 development personality x86_64 Linux' 'LINUX L2 UNAME ALL OK' >> build/linux-l2/busybox-expected
	cat tests/fixtures/linux-l2/granted.txt >> build/linux-l2/busybox-expected
	printf '%s\n' 'LINUX L2 CAT AGAIN OK' >> build/linux-l2/busybox-expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/linux-l2/user/linux_l2.elf)" EXTERNAL_EXPECTED="$(abspath build/linux-l2/busybox-expected)" EXTERNAL_KERNEL_FEATURES=linux-l1,spawn-image-rollback-test ABSD_LINUX_L2_BUSYBOX="$(ABSD_LINUX_L2_BUSYBOX)"

external-test: external-iso
	@set -eu; output="build/external.serial.log"; rm -f "$$output"; status=0; \
	timeout 180s $(QEMU) -cdrom build/absd-external.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	if [ "$(EXTERNAL_EXPECTED_MODE)" = regex ]; then \
		python3 -I scripts/check-external-output.py --regex "$$output" "$(EXTERNAL_EXPECTED)"; \
	else \
		python3 -I scripts/check-external-output.py "$$output" "$(EXTERNAL_EXPECTED)"; \
	fi; \
	grep -qx 'EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0' $$output; \
	grep -qx 'EXTERNAL WORKLOAD OK' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	if grep -q 'PANIC\|KERNEL FAULT\|EXTERNAL WORKLOAD FAILED' $$output; then echo "external-test: unexpected output matching 'PANIC\|KERNEL FAULT\|EXTERNAL WORKLOAD FAILED' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'external-test: embedded input and captured output matched exactly'

.PHONY: external-input-close-test
external-input-close-test:
	python3 -I scripts/external-input-close-test.py --qemu "$(QEMU)"

external-live-iso: external-build
	mkdir -p build/external-live/iso/boot/grub
	cp $(EXTERNAL_KERNEL) build/external-live/iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD live external workload" {' '  multiboot2 /boot/absd-kernel external-live dev-vm' '  boot' '}' > build/external-live/iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-external-live.iso build/external-live/iso

# The host waits for userspace readiness and then sends a generic bounded
# chunk stream over COM1. Output remains a captured pipe framed separately by
# init, so serial diagnostics can never be mistaken for application bytes.
external-live-test: external-live-iso
	@set -eu; output="build/external-live.serial.log"; socket="build/external-live.sock"; rm -f "$$output" "$$socket"; status=0; \
	$(QEMU) -cdrom build/absd-external-live.iso -display none -chardev socket,id=con,path="$$socket",server=on,wait=on -serial chardev:con -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 & qemu=$$!; \
	python3 -I scripts/external-live-session.py "$$socket" "$$output" "$(EXTERNAL_LIVE_INPUT)" "$${EXTERNAL_LIVE_MODE:-fragmented}" || { kill $$qemu 2>/dev/null || true; wait $$qemu 2>/dev/null || true; exit 1; }; \
	wait $$qemu || status=$$?; \
	python3 -I scripts/check-external-output.py "$$output" "$(EXTERNAL_EXPECTED)"; \
	grep -qx 'EXTERNAL INPUT ACCEPTED protocol=absd-stream-v1' "$$output"; \
	grep -qx "EXTERNAL INPUT EOF bytes=$$(stat -c %s "$(EXTERNAL_LIVE_BYTE_ORACLE)")" "$$output"; \
	grep -qx 'EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0' "$$output"; \
	grep -qx 'EXTERNAL WORKLOAD OK' "$$output"; grep -qx 'ABSD BOOT OK' "$$output"; \
	if grep -q 'PANIC\|KERNEL FAULT\|EXTERNAL WORKLOAD FAILED\|EXTERNAL INPUT REFUSED' "$$output"; then echo "external-live-test: unexpected output matching 'PANIC\|KERNEL FAULT\|EXTERNAL WORKLOAD FAILED\|EXTERNAL INPUT REFUSED' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo "external-live-test: post-boot stream matched exactly mode=$${EXTERNAL_LIVE_MODE:-fragmented}"

# Negative application-side stream probe. The host protocol must complete
# cleanly, while the selected child rejects its bytes and init reclaims every
# resource before reporting the expected failed external boot.
external-live-reject: external-live-iso
	@set -eu; output="build/external-live-reject.serial.log"; socket="build/external-live-reject.sock"; rm -f "$$output" "$$socket"; status=0; \
	$(QEMU) -cdrom build/absd-external-live.iso -display none -chardev socket,id=con,path="$$socket",server=on,wait=on -serial chardev:con -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 & qemu=$$!; \
	python3 -I scripts/external-live-session.py "$$socket" "$$output" "$(EXTERNAL_LIVE_INPUT)" "$${EXTERNAL_LIVE_MODE:-fragmented}" || { kill $$qemu 2>/dev/null || true; wait $$qemu 2>/dev/null || true; exit 1; }; \
	wait $$qemu || status=$$?; \
	grep -qx 'EXTERNAL INPUT ACCEPTED protocol=absd-stream-v1' "$$output"; \
	grep -qx "EXTERNAL INPUT EOF bytes=$$(stat -c %s "$(EXTERNAL_LIVE_BYTE_ORACLE)")" "$$output"; \
	grep -qx 'EXTERNAL status=99 frames=0 processes=0 cells=0 pipes=0' "$$output"; \
	grep -qx 'EXTERNAL WORKLOAD FAILED' "$$output"; \
	if grep -q 'ABSD BOOT OK\|PANIC\|KERNEL FAULT\|EXTERNAL INPUT REFUSED' "$$output"; then echo "external-live-reject: unexpected output matching 'ABSD BOOT OK\|PANIC\|KERNEL FAULT\|EXTERNAL INPUT REFUSED' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 7 ]; then echo "unexpected rejected-workload QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'external-live-reject: child rejection reclaimed cleanly'

external-live-negative: external-live-iso
	@set -eu; \
	for mode in malformed truncated; do \
	  output="build/external-live-$$mode.serial.log"; socket="build/external-live-$$mode.sock"; rm -f "$$output" "$$socket"; status=0; \
	  $(QEMU) -cdrom build/absd-external-live.iso -display none -chardev socket,id=con,path="$$socket",server=on,wait=on -serial chardev:con -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 & qemu=$$!; \
	  python3 -I scripts/external-live-session.py "$$socket" "$$output" "$(EXTERNAL_LIVE_INPUT)" "$$mode" || { kill $$qemu 2>/dev/null || true; wait $$qemu 2>/dev/null || true; exit 1; }; \
	  wait $$qemu || status=$$?; \
	  grep -q '^EXTERNAL INPUT REFUSED reason=' "$$output"; \
	  grep -qx 'EXTERNAL status=99 frames=0 processes=0 cells=0 pipes=0' "$$output"; \
	  grep -qx 'EXTERNAL WORKLOAD FAILED' "$$output"; \
	  if grep -q 'ABSD BOOT OK\|PANIC\|KERNEL FAULT' "$$output"; then echo "external-live-negative: unexpected output matching 'ABSD BOOT OK\|PANIC\|KERNEL FAULT' in $$output" >&2; exit 1; fi; \
	  if [ "$$status" -ne 7 ]; then echo "unexpected negative QEMU exit: $$status" >&2; exit 1; fi; \
	done; \
	echo 'EXTERNAL LIVE NEGATIVE OK malformed truncated'

# The block substrate probe runs init's durable path against a zero-filled
# scratch image on the primary IDE channel; the image is disposable.
block-probe-iso: build
	mkdir -p build/block-probe-iso/boot/grub
	cp $(KERNEL) build/block-probe-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD block probe" {' '  multiboot2 /boot/absd-kernel block-probe $(BLOCK_SELECT) dev-vm' '  boot' '}' > build/block-probe-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-block-probe.iso build/block-probe-iso

# BLOCK_TRACE=1 also records QEMU's command-issue and transfer events for
# this boot and holds the long-read section to them
# (scripts/block-probe-commands.py). Off by default: the events are a
# property of the QEMU build.
BLOCK_TRACE ?= 0
ifeq ($(BLOCK_DEVICE),nvme)
BLOCK_TRACE_EVENTS = -trace enable=pci_nvme_io_cmd -trace enable=pci_nvme_admin_cmd -trace enable=pci_nvme_read -trace enable=pci_nvme_write
else
BLOCK_TRACE_EVENTS = -trace enable=ide_bus_exec_cmd -trace enable=ide_dma_cb -trace enable=ide_sector_read -trace enable=ide_sector_write -trace enable=process_ncq_command -trace enable=execute_ncq_command_read -trace enable=execute_ncq_command_write -trace enable=execute_ncq_command_unsup
endif
ifeq ($(BLOCK_TRACE),1)
BLOCK_TRACE_ARGS = $(BLOCK_TRACE_EVENTS) -D build/block-probe.trace
else
BLOCK_TRACE_ARGS =
endif
ifeq ($(BLOCK_DEVICE),ata)
BLOCK_LONG_READS = taken
else
BLOCK_LONG_READS = refused
endif
block-probe-test: block-probe-iso
	@set -eu; output="build/block-probe.serial.log"; image="build/block-probe.img"; rm -f "$$output" "$$image" build/block-probe.trace; status=0; \
	truncate -s 2M "$$image"; \
	timeout 180s $(QEMU) $(BLOCK_TRACE_ARGS) -cdrom build/absd-block-probe.iso $(BLOCK_ATTACH) -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	grep -qx 'BLOCK DEVICE OK sectors=4096' $$output; \
	grep -qx 'BLOCK BACKEND $(BLOCK_DEVICE) access=read-write' $$output; \
	python3 -I scripts/check-external-output.py "$$output" tests/block-probe-expected.txt; \
	if [ '$(BLOCK_DEVICE)' = ata ]; then grep -q 'static-prdt admitted$$' $$output; grep -qx 'ATA DMA first-complete read sectors=128' $$output; if grep -q '^BLOCK LONG READ REFUSED' $$output; then echo 'block-probe-test: ATA DMA refused a long read' >&2; exit 1; fi; \
	else grep -qx 'BLOCK LONG READ REFUSED backend=$(BLOCK_DEVICE) limit=8' $$output; fi; \
	if [ '$(BLOCK_TRACE)' = 1 ]; then python3 -I scripts/block-probe-commands.py build/block-probe.trace $(BLOCK_LONG_READS) 4096; fi; \
	python3 -I scripts/block-probe-image-check.py "$$image"; \
	grep -q '^DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 block_reads=[1-9][0-9]* block_writes=[1-9][0-9]* block_flushes=3 block_errors=[0-9]* block_waits=[0-9]* block_irqs=$(BLOCK_IRQS) ticks=[0-9]*$$' $$output; \
	grep -qx 'DURABLE WORKLOAD OK' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	if grep -q 'PANIC\|KERNEL FAULT\|DURABLE WORKLOAD FAILED' $$output; then echo "block-probe-test: unexpected output matching 'PANIC\|KERNEL FAULT\|DURABLE WORKLOAD FAILED' in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	rm -f "$$image"; \
	echo 'block-probe-test: sector transfers, flush, refusals, and extent recovery passed (backend $(BLOCK_DEVICE))'

# The kernel-stack red zone (src/kernel_stack_guard.rs). A test-init kernel
# booted with `kernel-stack-overflow-test` runs PID 1's first syscall deep
# into the lowest page of its kernel stack and no further: the boot must
# stop with the named report on that syscall's return and never reach a
# verdict. The fixture recurses in a fixed 264-byte assembly level, checked
# here in the linked kernel, stops at least 2048 bytes above the stack's
# base, and reports that the frame under the stack did not change. A
# production kernel has no fixture; it refuses a line that is only this word
# and ignores the word beside a startup mode.
.PHONY: kernel-stack-overflow-iso kernel-stack-overflow-test
kernel-stack-overflow-iso: build fpu-build
	python3 -I scripts/check-init-profile.py --kernel test $(SUITE_KERNEL)
	@if grep -aq 'KERNEL STACK OVERFLOW FIXTURE' $(KERNEL); then echo 'kernel-stack-overflow: production kernel contains the fixture' >&2; exit 1; fi
	@grep -aq 'KERNEL STACK OVERFLOW pid=' $(KERNEL) || { echo 'kernel-stack-overflow: production kernel lacks the red-zone report' >&2; exit 1; }
	@grep -aq 'KERNEL STACK OVERFLOW FIXTURE' $(SUITE_KERNEL) || { echo 'kernel-stack-overflow: test-init kernel lacks the fixture' >&2; exit 1; }
	@found="$$(objdump -d --no-show-raw-insn --disassemble=kernel_stack_dive $(SUITE_KERNEL) | sed -n 's/^ *[0-9a-f]*:\t//p' | grep -v '^int3' | sed 's/ *[0-9a-f]* <.*>$$//' | tr -s ' ' | tr '\n' ';')"; \
	want='sub $$0x100,%rsp;movabs $$0x5a5a5a5a5a5a5a5a,%rax;mov %rax,(%rsp);xor %eax,%eax;lea -0x108(%rsp),%rcx;cmp %rdi,%rcx;jb;call;inc %rax;add $$0x100,%rsp;ret;'; \
	if [ "$$found" != "$$want" ]; then echo "kernel-stack-overflow: fixture is not the fixed 264-byte level: $$found" >&2; exit 1; fi
	mkdir -p build/kernel-stack-overflow-iso/boot/grub
	cp $(SUITE_KERNEL) build/kernel-stack-overflow-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD kernel stack overflow test" {' '  multiboot2 /boot/absd-kernel kernel-stack-overflow-test dev-vm' '  boot' '}' > build/kernel-stack-overflow-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-kernel-stack-overflow.iso build/kernel-stack-overflow-iso >/dev/null 2>&1

kernel-stack-overflow-test: kernel-stack-overflow-iso
	@set -eu; output="build/kernel-stack-overflow.serial.log"; : > "$$output"; status=0; \
	timeout 120s $(QEMU) -cdrom build/absd-kernel-stack-overflow.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	grep -qx 'KERNEL STACK OVERFLOW FIXTURE armed' $$output; \
	lowest="$$(sed -n 's/^KERNEL STACK OVERFLOW FIXTURE pid=1 levels=[1-9][0-9]* level_bytes=264 lowest_offset=\([0-9][0-9]*\) below_base=unchanged$$/\1/p' $$output)"; \
	test -n "$$lowest" || { echo "kernel-stack-overflow-test: no fixture line with the frame below the stack unchanged in $$output" >&2; exit 1; }; \
	if [ "$$lowest" -lt 2048 ] || [ "$$lowest" -ge 2312 ]; then echo "kernel-stack-overflow-test: fixture reached offset $$lowest, outside 2048..2311" >&2; exit 1; fi; \
	grep -qx "KERNEL STACK OVERFLOW pid=1 site=syscall-return red_zone_offset=$$lowest stack_bytes=32768" $$output; \
	test "$$(grep -c '^KERNEL STACK OVERFLOW pid=' $$output)" -eq 1; \
	grep -q '^ABSD PANIC' $$output; \
	if grep -q 'ABSD BOOT OK\|USER EXIT pid=1 \|USER FAULT\|FAULT1 \|KERNEL FAULT vector=' $$output; then echo "kernel-stack-overflow-test: boot went on after the overflow in $$output" >&2; exit 1; fi; \
	if [ "$$status" -eq 0 ] || [ "$$status" -eq 3 ] || [ "$$status" -eq 124 ]; then echo "kernel-stack-overflow-test: unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo "kernel-stack-overflow-test: red zone breach at offset $$lowest reported, frame below the stack unchanged, boot stopped"

# Kernel-level NVMe qualification ISOs: write a pattern with the namespace
# selected writable, verify it read-only on a fresh boot, and a boot whose
# `nvme-write=` names a different serial (must stay read-only). Under EFI,
# GRUB sets no framebuffer for a multiboot2 kernel ("no suitable video mode
# found") unless the video drivers are loaded, hence `insmod all_video`.
nvme-iso: build
	@set -eu; for phase in write:'nvme-qualify-write nvme-write=$(NVME_SERIAL)' verify:'nvme-qualify-verify' other:'nvme-qualify-write nvme-write=not-$(NVME_SERIAL)'; do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  mkdir -p build/nvme-$$name-iso/boot/grub; cp $(KERNEL) build/nvme-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD NVMe qualification" {' "  multiboot2 /boot/absd-kernel $$line console-diag dev-vm" '  boot' '}' > build/nvme-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-nvme-$$name.iso build/nvme-$$name-iso >/dev/null 2>&1; \
	done

# Identify, known-block writes and read-back, FLUSH, namespace-boundary
# refusals, fresh-boot reinitialization over the same image, and the
# read-only default, against one QEMU NVMe namespace. The host checks the
# image file itself between boots (scripts/nvme-image-check.py). A 4 KiB-LBA
# namespace must be refused by name.
.PHONY: nvme-first-read-test
nvme-first-read-test: nvme-iso
	python3 -I scripts/nvme-first-read-test.py --self-test
	python3 -I scripts/nvme-first-read-test.py --qemu '$(QEMU)'

nvme-test: nvme-iso
	@set -eu; image="build/nvme.img"; rm -f "$$image" build/nvme-*.serial.log; truncate -s 2M "$$image"; \
	boot() { status=0; timeout 60s $(QEMU) -cdrom "build/absd-nvme-$$1.iso" -drive if=none,id=nvm,file="$$image",format=raw -device nvme,serial=$(NVME_SERIAL),drive=nvm$$3 -display none -serial file:"build/nvme-$$2.serial.log" -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	  if grep -q 'PANIC\|KERNEL FAULT' "build/nvme-$$2.serial.log"; then echo "nvme-test: unexpected output matching 'PANIC\|KERNEL FAULT' in build/nvme-$$2.serial.log" >&2; exit 1; fi; echo "$$status"; }; \
	log=build/nvme-write.serial.log; test "$$(boot write write '')" -eq 3; \
	grep -q '^NVME CONTROLLER pci=[0-9a-f:.]* vendor=1b36 device=0010 .* serial=$(NVME_SERIAL) ' $$log; \
	grep -qx 'NVME NAMESPACE nsid=1 lba_bytes=512 sectors=4096 access=read-write (selected by nvme-write)' $$log; \
	grep -qx 'BLOCK BACKEND nvme access=read-write' $$log; \
	grep -qx 'NVME BLOCK OK lbas=5 sectors=4096' $$log; grep -qx 'NVME FLUSH OK flush_commands=1' $$log; \
	grep -qx 'NVME BOUNDS OK kernel=OutOfRange device_status=0x0080' $$log; \
	python3 -I scripts/nvme-image-check.py "$$image"; before="$$(sha256sum < "$$image")"; \
	log=build/nvme-verify.serial.log; test "$$(boot verify verify '')" -eq 3; \
	grep -qx 'NVME NAMESPACE nsid=1 lba_bytes=512 sectors=4096 access=read-only' $$log; \
	grep -qx 'NVME REINIT OK lbas=5' $$log; grep -qx 'NVME READ ONLY OK' $$log; \
	test "$$before" = "$$(sha256sum < "$$image")"; \
	log=build/nvme-other.serial.log; test "$$(boot other other '')" -eq 7; \
	grep -qx 'NVME NAMESPACE nsid=1 lba_bytes=512 sectors=4096 access=read-only' $$log; \
	grep -qx 'NVME QUALIFY FAILED namespace not selected writable lba=0' $$log; \
	test "$$before" = "$$(sha256sum < "$$image")"; \
	log=build/nvme-4k.serial.log; test "$$(boot write 4k ',logical_block_size=4096,physical_block_size=4096')" -eq 7; \
	grep -qx 'NVME UNAVAILABLE Refused(LbaFormat { lba_bytes: 4096, metadata_bytes: 0 })' $$log; \
	grep -qx 'block: no device' $$log; \
	test "$$before" = "$$(sha256sum < "$$image")"; \
	rm -f "$$image"; \
	echo 'nvme-test: NVME BLOCK OK, NVME FLUSH OK, bounds, reinit, read-only default, 4 KiB refusal'

# Kernel-level AHCI qualification ISOs (src/ahci_check.rs): write with the
# disk selected by `ahci-write=`, verify read-only with `ahci-disk=`, a wrong
# serial, a boot naming no disk, and the fault boots. Run by
# scripts/ahci-block-test.py under QEMU's ich9-ahci with two disks.
AHCI_PHASES := write:'ahci-qualify-write ahci-write=$(AHCI_SERIAL)' \
	verify:'ahci-qualify-verify ahci-disk=$(AHCI_SERIAL)' \
	verify-none:'ahci-qualify-verify' \
	other:'ahci-qualify-write ahci-write=not-$(AHCI_SERIAL)' \
	device-error:'ahci-qualify-device-error ahci-write=$(AHCI_SERIAL)' \
	timeout:'ahci-qualify-timeout ahci-write=$(AHCI_SERIAL)' \
	stuck-stop:'ahci-qualify-stuck-stop ahci-write=$(AHCI_SERIAL)' \
	pending:'ahci-qualify-write ahci-write=$(AHCI_SERIAL) ahci-pretend-pending=1' \
	decode-off:'ahci-qualify-write ahci-write=$(AHCI_SERIAL) ahci-pretend-decode-off'
.PHONY: ahci-iso ahci-test
ahci-iso: build
	@set -eu; for phase in $(AHCI_PHASES); do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  mkdir -p build/ahci-$$name-iso/boot/grub; cp $(KERNEL) build/ahci-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD AHCI qualification" {' "  multiboot2 /boot/absd-kernel $$line dev-vm" '  boot' '}' > build/ahci-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-ahci-$$name.iso build/ahci-$$name-iso >/dev/null 2>&1; \
	done

# Known-block writes and read-back, an eight-sector run, FLUSH CACHE EXT,
# bounds, fresh-boot re-read, read-only default, wrong serial, no selection,
# an injected device error, both retirement paths, and refusal of a
# controller with a port not idle before any controller-wide write; the host checks both
# disk images after every boot (scripts/ahci-image-check.py).
ahci-test: ahci-iso
	python3 -I scripts/ahci-image-check.py --self-test
	python3 -I scripts/ahci-block-test.py --self-test
	python3 -I scripts/ahci-block-test.py --qemu '$(QEMU)'

# GPT partition qualification ISOs (docs/hardware/GPT-PARTITION.md): the
# device is one GPT partition of the AHCI disk, named by its unique GUID.
# Run by scripts/gpt-partition-test.py on images it builds (an ESP and the
# ABSD partition on a 128 MiB disk); the script checks this GUID.
GPT_PARTITION_GUID := 5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5d
GPT_PHASES := read:'block-partition-qualify ahci-disk=$(AHCI_SERIAL) block-partition=$(GPT_PARTITION_GUID)' \
	write-selected:'block-partition-qualify ahci-write=$(AHCI_SERIAL) block-partition=$(GPT_PARTITION_GUID)' \
	wrong-guid:'block-partition-qualify ahci-disk=$(AHCI_SERIAL) block-partition=5a8b3c2d-1e4f-4a6b-8c9d-0e1f2a3b4c5e' \
	malformed:'block-partition-qualify ahci-disk=$(AHCI_SERIAL) block-partition=not-a-guid' \
	durable:'block-probe ahci-write=$(AHCI_SERIAL) block-partition=$(GPT_PARTITION_GUID)'
.PHONY: gpt-partition-iso gpt-partition-test
gpt-partition-iso: build
	@set -eu; for phase in $(GPT_PHASES); do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  mkdir -p build/gpt-$$name-iso/boot/grub; cp $(KERNEL) build/gpt-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD GPT partition qualification" {' "  multiboot2 /boot/absd-kernel $$line dev-vm" '  boot' '}' > build/gpt-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-gpt-$$name.iso build/gpt-$$name-iso >/dev/null 2>&1; \
	done

# Block-layer reads of the partition (its first and last sectors, a run,
# bounds at its length), refusals by name with no device and no fallback,
# block-probe's durable workload inside a writable partition, and host
# checks that nothing outside the ABSD partition (the ESP included) changed.
gpt-partition-test: gpt-partition-iso
	python3 -I scripts/gpt-partition-test.py --self-test
	python3 -I scripts/gpt-partition-test.py --qemu '$(QEMU)'

# The hybrid BIOS+EFI ISO for a first physical boot (docs/PHYSICAL-BOOT.md).
# No entry selects a writable disk: the NVMe namespace, if any, is
# identified and read only. `halt-on-exit` keeps the last screen instead of
# touching the QEMU debug-exit port.
OVMF ?= /usr/share/ovmf/OVMF.fd
# The physical ISO carries a kernel built with `block-read-only`: it can
# submit no block write or flush to any device, whatever the command line
# says. It is built in its own target directory so ordinary builds never
# overwrite it.
PHYSICAL_TARGET := build/physical/target
PHYSICAL_KERNEL := $(PHYSICAL_TARGET)/debug/absd-kernel
physical-build:
	CARGO_TARGET_DIR=$(PHYSICAL_TARGET) $(KERNEL_CARGO) rustc --bin absd-kernel --features block-read-only -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1

# #185 (steward-approved; no physical host touched): the mode-0 suite is
# test-init only, so the menus' `suite` entries boot a second ELF built
# `block-read-only test-init`; every other entry stays on the production
# read-only kernel. physical-iso-gate.sh checks both.
PHYSICAL_SUITE_TARGET := build/physical-suite/target
PHYSICAL_SUITE_KERNEL := $(PHYSICAL_SUITE_TARGET)/debug/absd-kernel
.PHONY: physical-suite-build
physical-suite-build:
	CARGO_TARGET_DIR=$(PHYSICAL_SUITE_TARGET) $(KERNEL_CARGO) rustc --bin absd-kernel --features "block-read-only test-init" -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
	python3 -I scripts/check-init-profile.py --kernel test $(PHYSICAL_SUITE_KERNEL)

physical-iso: physical-build physical-suite-build
	rm -rf build/physical-iso
	mkdir -p build/physical-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/physical-iso/boot/absd-kernel
	cp $(PHYSICAL_SUITE_KERNEL) build/physical-iso/boot/absd-suite-kernel
	printf '%s\n' 'insmod all_video' 'set timeout=10' 'set default=0' \
	  'menuentry "ABSD physical probe: boot suite, no disk bound by default" {' '  multiboot2 /boot/absd-suite-kernel suite console-diag halt-on-exit' '  boot' '}' \
	  'menuentry "ABSD kernel fault postmortem" {' '  multiboot2 /boot/absd-kernel kernel-fault-test console-diag halt-on-exit' '  boot' '}' \
	  > build/physical-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-physical.iso build/physical-iso
	@sha256sum build/absd-physical.iso $(PHYSICAL_KERNEL)

# The physical survey ISO (docs/hardware/HP-Z2-MINI-G3-FIRST-BOOT.md): the
# same read-only kernel, default entry `survey` (identity by reads only, no
# storage or network controller started), then the suite and postmortem
# entries of the physical ISO. A separate artifact with its own pin.
SURVEY_ISO := build/absd-physical-survey.iso
survey-iso: physical-build physical-suite-build
	rm -rf build/survey-iso
	mkdir -p build/survey-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/survey-iso/boot/absd-kernel
	cp $(PHYSICAL_SUITE_KERNEL) build/survey-iso/boot/absd-suite-kernel
	printf '%s\n' 'insmod all_video' 'set timeout=10' 'set default=0' \
	  'menuentry "ABSD physical survey: identity only, disks and network untouched" {' '  multiboot2 /boot/absd-kernel survey console-diag halt-on-exit' '  boot' '}' \
	  'menuentry "ABSD physical probe: boot suite, no disk bound by default" {' '  multiboot2 /boot/absd-suite-kernel suite console-diag halt-on-exit' '  boot' '}' \
	  'menuentry "ABSD kernel fault postmortem" {' '  multiboot2 /boot/absd-kernel kernel-fault-test console-diag halt-on-exit' '  boot' '}' \
	  > build/survey-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(SURVEY_ISO) build/survey-iso
	@sha256sum $(SURVEY_ISO) $(PHYSICAL_KERNEL)

# absd-coord #109 (docs/RTL8125.md): the read-only kernel with one RTL8125
# bring-up mode as its only GRUB entry, for a VFIO guest on a test host.
# RTL8125_MODE is the command line, e.g. `make rtl8125-iso
# RTL8125_MODE=rtl8125-probe`. Exits QEMU through isa-debug-exit when the
# guest is given that device; halts otherwise.
RTL8125_MODE ?= rtl8125-probe
RTL8125_ISO := build/absd-rtl8125.iso
.PHONY: rtl8125-iso
rtl8125-iso: physical-build
	rm -rf build/rtl8125-iso
	mkdir -p build/rtl8125-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/rtl8125-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'set default=0' \
	  'menuentry "ABSD RTL8125: $(RTL8125_MODE)" {' '  multiboot2 /boot/absd-kernel $(RTL8125_MODE) dev-vm' '  boot' '}' \
	  > build/rtl8125-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(RTL8125_ISO) build/rtl8125-iso
	@sha256sum $(RTL8125_ISO) $(PHYSICAL_KERNEL)

# The AHCI census ISO (absd-coord #45, docs/hardware/SATA-AHCI-CENSUS.md):
# the read-only kernel with the census as its default entry (exits QEMU) and
# a halting entry for a physical machine. Gate: scripts/ahci-census-check.py
# under q35/ich9-ahci with two disks and a CD, QEMU traces showing IDENTIFY
# DEVICE as the only ATA command, images unchanged; a machine without AHCI;
# the pretend-RAID fixture's refusal; an empty controller.
AHCI_CENSUS_ISO := build/absd-ahci-census.iso
ahci-census-iso: physical-build
	rm -rf build/ahci-census-iso
	mkdir -p build/ahci-census-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/ahci-census-iso/boot/absd-kernel
	printf '%s\n' 'insmod all_video' 'set timeout=10' 'set default=0' \
	  'menuentry "ABSD AHCI census: refused unless selected by dma-uncontained= (halts on screen)" {' '  multiboot2 /boot/absd-kernel ahci-census console-diag halt-on-exit' '  boot' '}' \
	  'menuentry "ABSD AHCI census: IDENTIFY only, nothing written (exits QEMU)" {' '  multiboot2 /boot/absd-kernel ahci-census' '  boot' '}' \
	  'menuentry "ABSD AHCI census: pretend-RAID refusal fixture (halts)" {' '  multiboot2 /boot/absd-kernel ahci-census ahci-census-pretend-raid console-diag halt-on-exit' '  boot' '}' \
	  > build/ahci-census-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(AHCI_CENSUS_ISO) build/ahci-census-iso
	@sha256sum $(AHCI_CENSUS_ISO) $(PHYSICAL_KERNEL)
# The gate's ISOs: the same kernel with the QEMU-exiting census, and with
# the pretend-RAID fixture, as default entries (GRUB entries cannot be
# chosen from QEMU's command line). The physical ISO's default halts.
ahci-census-qemu-iso: physical-build
	rm -rf build/ahci-census-qemu-iso
	mkdir -p build/ahci-census-qemu-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/ahci-census-qemu-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AHCI census (exits QEMU)" {' '  multiboot2 /boot/absd-kernel ahci-census dev-vm' '  boot' '}' > build/ahci-census-qemu-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-ahci-census-qemu.iso build/ahci-census-qemu-iso
ahci-census-raid-iso: physical-build
	rm -rf build/ahci-census-raid-iso
	mkdir -p build/ahci-census-raid-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/ahci-census-raid-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AHCI census: pretend-RAID refusal fixture" {' '  multiboot2 /boot/absd-kernel ahci-census ahci-census-pretend-raid dev-vm' '  boot' '}' > build/ahci-census-raid-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-ahci-census-raid.iso build/ahci-census-raid-iso
# The stuck-stop fixture: the first IDENTIFY's post-command engine stop is
# treated as failed (QEMU's engine always stops), so the gate sees the
# controller-level fail-closed path.
ahci-census-stuck-iso: physical-build
	rm -rf build/ahci-census-stuck-iso
	mkdir -p build/ahci-census-stuck-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/ahci-census-stuck-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AHCI census: stuck engine stop fixture" {' '  multiboot2 /boot/absd-kernel ahci-census ahci-census-pretend-stuck-stop dev-vm' '  boot' '}' > build/ahci-census-stuck-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-ahci-census-stuck.iso build/ahci-census-stuck-iso

.PHONY: ahci-census-test
ahci-census-test: ahci-census-iso ahci-census-qemu-iso ahci-census-raid-iso ahci-census-stuck-iso
	python3 -I scripts/ahci-census-check.py --iso build/absd-ahci-census-qemu.iso --raid-iso build/absd-ahci-census-raid.iso --stuck-iso build/absd-ahci-census-stuck.iso --physical-iso $(AHCI_CENSUS_ISO) --work build/ahci-census --qemu "$(QEMU)"

# The survey ISO's gate (scripts/survey-gate.sh): its entries, then its
# default entry under SeaBIOS and OVMF with NVMe, e1000, and ATA attached,
# screen matched against serial, QEMU device traces showing no PCI
# configuration write and no storage or NIC register write after the
# kernel's first line; a positive control; then physical-iso-gate.sh on it.
survey-gate: survey-iso
	@sh scripts/survey-gate.sh $(SURVEY_ISO) $(PHYSICAL_KERNEL) "$(QEMU)" "$(OVMF)"
	@sh scripts/physical-iso-gate.sh $(SURVEY_ISO) $(PHYSICAL_KERNEL) "$(QEMU)" $(PHYSICAL_SUITE_KERNEL)

# Boots that exact ISO under QEMU with SeaBIOS and, when present, OVMF,
# with a patterned NVMe namespace attached: the whole screen must match the
# serial stream, the namespace must be identified read-only, and the image
# must be byte-for-byte unchanged afterwards.
# The physical ISO carries no dev-vm word and selects no device, so the C7
# bind planner binds no uncontained storage (docs/GENERIC-X86.md, owner ruling
# 2026-12-04): the NVMe is refused (not-selected), stopped by the quiesce, and
# its image is unchanged.
physical-iso-test: physical-iso
	@set -eu; image="build/physical-nvme.img"; rm -f "$$image"; truncate -s 2M "$$image"; \
	printf 'ABSD PHYSICAL READ-ONLY WITNESS' | dd of="$$image" conv=notrunc status=none; \
	before="$$(sha256sum < "$$image")"; \
	attach="$(QEMU) -drive if=none,id=nvm,file=$$image,format=raw -device nvme,serial=physical-witness,drive=nvm"; \
	for firmware in bios efi; do \
	  if [ $$firmware = efi ] && [ ! -f "$(OVMF)" ]; then echo "physical-iso-test: no OVMF at $(OVMF); EFI boot not run"; continue; fi; \
	  log="build/physical-$$firmware.serial.log"; extra=""; [ $$firmware = efi ] && extra="--firmware $(OVMF)"; \
	  python3 -I scripts/framebuffer-check.py --iso build/absd-physical.iso --serial "$$log" --screen "build/physical-$$firmware.ppm" --until 'ABSD BOOT OK' --halt-code 0 --timeout 300 --qemu "$$attach" $$extra; \
	  grep -qx 'BLOCK WRITES DISABLED: read-only build' "$$log"; \
	  python3 -I scripts/check-nvme-not-bound.py --record "$$log"; \
	  grep -q '^TIMER OK ticks=' "$$log"; \
	  grep -qx 'USER PREEMPTION OK' "$$log"; grep -qx 'ABSD BOOT OK' "$$log"; \
	  test "$$before" = "$$(sha256sum < "$$image")"; \
	  echo "physical-iso-test: $$firmware boot matched on screen; NVMe not bound (no dev-vm, no selection) and untouched"; \
	done; rm -f "$$image"

# The physical ISO's safety gate: the ISO's own kernel and GRUB entries,
# then that kernel booted with write-requesting command lines against
# scratch NVMe and ATA images, with QEMU device traces (scripts/physical-iso-gate.sh).
physical-iso-gate: physical-iso-test
	@sh scripts/physical-iso-gate.sh build/absd-physical.iso $(PHYSICAL_KERNEL) "$(QEMU)" $(PHYSICAL_SUITE_KERNEL)

# The laptop-shaped QEMU machine (scripts/laptop-test.sh): q35, OVMF, USB
# boot, NVMe only, no serial port; all evidence read back from the screen.
laptop-test: physical-iso nvme-iso ps2-keyboard-iso
	@sh scripts/laptop-test.sh build/absd-physical.iso build/absd-nvme-write.iso build/absd-nvme-verify.iso "$(QEMU)"
	@sh scripts/ps2-keyboard-test.sh build/absd-ps2-keyboard-shell.iso build/absd-ps2-keyboard-refuse.iso "$(QEMU)"

# The opt-in i8042 keyboard (docs/PS2-KEYBOARD.md) on the same machine: the
# shell with `ps2-keyboard`, typed at through QEMU's PS/2 keyboard, and the
# refused pairing with `usb-keyboard`. Part of laptop-test; also runs alone.
.PHONY: ps2-keyboard-iso ps2-keyboard-test
ps2-keyboard-iso: build
	@set -eu; for phase in shell:'shell ps2-keyboard console-diag halt-on-exit' refuse:'shell ps2-keyboard usb-keyboard console-diag halt-on-exit'; do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  mkdir -p build/ps2-keyboard-$$name-iso/boot/grub; cp $(KERNEL) build/ps2-keyboard-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD PS/2 keyboard" {' "  multiboot2 /boot/absd-kernel $$line" '  boot' '}' > build/ps2-keyboard-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-ps2-keyboard-$$name.iso build/ps2-keyboard-$$name-iso >/dev/null 2>&1; \
	done

ps2-keyboard-test: ps2-keyboard-iso
	@sh scripts/ps2-keyboard-test.sh build/absd-ps2-keyboard-shell.iso build/absd-ps2-keyboard-refuse.iso "$(QEMU)"

# Informational: one legacy assumption varied at a time on the laptop
# machine; outcomes land in build/laptop-matrix/summary.txt.
laptop-matrix: physical-iso
	@sh scripts/laptop-matrix.sh build/absd-physical.iso "$(QEMU)"

# Bounded xHCI bring-up ISOs (docs/xhci-20261010/RECORD.md): the probe
# boot, three rounds in one boot, the hotplug boot, and one per injected
# fault. `xhci-probe` is the only mode word that touches an xHCI.
xhci-iso: fpu-build
	@set -eu; for phase in probe:'xhci-probe' rounds:'xhci-probe xhci-rounds=3' hotplug:'xhci-probe xhci-hotplug' \
	    bar-bounds:'xhci-probe xhci-fault=bar-bounds' run-timeout:'xhci-probe xhci-fault=run-timeout' \
	    command-timeout:'xhci-probe xhci-fault=command-timeout' foreign-event:'xhci-probe xhci-fault=foreign-event' \
	    malformed-event:'xhci-probe xhci-fault=malformed-event' bad-slot:'xhci-probe xhci-fault=bad-slot' \
	    stale-event:'xhci-probe xhci-fault=stale-event' short-read:'xhci-probe xhci-fault=short-read' \
	    scratch-one:'xhci-probe xhci-scratchpads=1 xhci-observe' \
	    scratch-many:'xhci-probe xhci-scratchpads=32 xhci-rounds=2 xhci-observe' \
	    scratch-limit:'xhci-probe xhci-scratchpads=64 xhci-observe' \
	    scratch-over:'xhci-probe xhci-scratchpads=65' \
	    page-8k:'xhci-probe xhci-scratchpads=4 xhci-pagesize=2' \
	    page-multi:'xhci-probe xhci-scratchpads=4 xhci-pagesize=3' \
	    page-multi-none:'xhci-probe xhci-pagesize=3' \
	    scratch-alloc:'xhci-probe xhci-scratchpads=8 xhci-fault=scratchpad-alloc xhci-rounds=2' \
	    scratch-reclaim:'xhci-probe xhci-scratchpads=2 xhci-fault=early-reclaim' \
	    legacy-release:'xhci-probe xhci-firmware=release' \
	    legacy-delayed:'xhci-probe xhci-firmware=delayed' \
	    legacy-never:'xhci-probe xhci-firmware=never' \
	    legacy-late:'xhci-probe xhci-firmware=late' \
	    legacy-reacquire-smi:'xhci-probe xhci-firmware=reacquire-smi' \
	    legacy-duplicate:'xhci-probe xhci-firmware=duplicate' \
	    legacy-smi:'xhci-probe xhci-firmware=smi-flip' \
	    legacy-smi-stuck:'xhci-probe xhci-firmware=smi-stuck' \
	    legacy-clears-os:'xhci-probe xhci-firmware=clears-os' \
	    legacy-unowned:'xhci-probe xhci-firmware=unowned' \
	    legacy-reacquire:'xhci-probe xhci-firmware=reacquire xhci-scratchpads=2' \
	    legacy-reacquire-late:'xhci-probe xhci-firmware=reacquire-late xhci-scratchpads=2' \
	    both:'xhci-probe xhci-firmware=delayed xhci-scratchpads=32 xhci-observe' \
	    both-alloc:'xhci-probe xhci-firmware=release xhci-scratchpads=8 xhci-fault=scratchpad-alloc xhci-rounds=2' \
	    both-run-timeout:'xhci-probe xhci-firmware=release xhci-scratchpads=8 xhci-fault=run-timeout' \
	    both-never:'xhci-probe xhci-firmware=never xhci-scratchpads=8' \
	    both-ovmf:'xhci-probe xhci-firmware=delayed xhci-scratchpads=32' \
	    quiesce:'xhci-quiesce' quiesce-release:'xhci-quiesce xhci-firmware=release' \
	    quiesce-never:'xhci-quiesce xhci-firmware=never' quiesce-smi-stuck:'xhci-quiesce xhci-firmware=smi-stuck' \
	    quiesce-reacquire:'xhci-quiesce xhci-firmware=reacquire'; do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  mkdir -p build/xhci-$$name-iso/boot/grub; cp $(SUITE_KERNEL) build/xhci-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD xHCI qualification" {' "  multiboot2 /boot/absd-kernel $$line dev-vm" '  boot' '}' > build/xhci-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-xhci-$$name.iso build/xhci-$$name-iso >/dev/null 2>&1; \
	done

# Controller present/absent/empty, never probed by the default boot, three
# rounds, super/high/full speeds, register bounds, run and command
# timeouts, substituted foreign, malformed and stale events, a real short
# data stage, the controller's own error completion, detach/re-attach over QMP, the bounded hotplug wait,
# and an OVMF-used controller (scripts/xhci-test.sh). QEMU qemu-xhci only.
xhci-test: xhci-iso suite-iso
	@sh scripts/xhci-test.sh "$(QEMU)"

# Admitted stage 1 MSI-X controller cases and their MSI-only repeats. Ordinary boots do not probe USB.
.PHONY: xhci-controller-iso xhci-controller-test
xhci-controller-iso: fpu-build
	@set -eu; for phase in base:'xhci-controller' observe:'xhci-controller xhci-observe' rounds:'xhci-controller xhci-rounds=3' \
	    masked:'xhci-controller xhci-fault=masked-vector' storm:'xhci-controller xhci-fault=interrupt-storm' \
	    late:'xhci-controller xhci-fault=late-msi' run-timeout:'xhci-controller xhci-fault=run-timeout' \
	    legacy-smi:'xhci-controller xhci-firmware=smi-flip' legacy-reacquire:'xhci-controller xhci-firmware=reacquire-smi' \
	    legacy-probe-loss:'xhci-controller xhci-firmware=reacquire'; do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  mkdir -p build/xhci-controller-$$name-iso/boot/grub; cp $(SUITE_KERNEL) build/xhci-controller-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'set timeout=0' 'menuentry "ABSD USB controller" {' "  multiboot2 /boot/absd-kernel $$line dev-vm" '  boot' '}' > build/xhci-controller-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-xhci-controller-$$name.iso build/xhci-controller-$$name-iso >/dev/null 2>&1; \
	done

xhci-controller-test: xhci-controller-iso
	python3 -I scripts/xhci-controller-test.py "$(QEMU)"

.PHONY: fault-qualification-build
fault-qualification-build:
	CARGO_TARGET_DIR=build/fault-qual/target $(KERNEL_CARGO) rustc --bin absd-kernel --features fault-qualification -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
	python3 -I scripts/check-init-profile.py --kernel fault-qualification $(FAULT_KERNEL)

.PHONY: usb-keyboard-iso
usb-keyboard-iso: build fault-qualification-build
	@set -eu; for phase in production:'shell usb-keyboard usb-keyboard-observe' \
	    base:'shell usb-keyboard usb-keyboard-observe' \
	    masked:'shell usb-keyboard usb-keyboard-observe usb-keyboard-fault=masked-vector' \
	    console-test:'shell usb-keyboard usb-keyboard-observe usb-keyboard-test' \
	    recover:'shell usb-keyboard usb-keyboard-observe usb-keyboard-recover' \
	    recover-late-entry:'shell usb-keyboard usb-keyboard-observe usb-keyboard-recover usb-keyboard-recovery-test=late-entry' \
	    recover-reset-timeout:'shell usb-keyboard usb-keyboard-observe usb-keyboard-recover usb-keyboard-recovery-test=reset-timeout' \
	    recover-enumeration-hold:'shell usb-keyboard usb-keyboard-observe usb-keyboard-recover usb-keyboard-recovery-test=enumeration-hold' \
	    combo-probe:'xhci-probe usb-keyboard' combo-ap:'usb-keyboard smp-kernel-only' \
	    combo-controller:'xhci-controller usb-keyboard' \
	    combo-test:'usb-keyboard usb-keyboard-test' combo-recovery:'shell usb-keyboard-recover'; do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  case $$name in masked|console-test|recover-late-entry|recover-reset-timeout|recover-enumeration-hold|combo-test) kernel=$(FAULT_KERNEL) ;; *) kernel=$(KERNEL) ;; esac; \
  mkdir -p build/usb-keyboard-$$name-iso/boot/grub; cp $$kernel build/usb-keyboard-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'set timeout=0' 'menuentry "ABSD USB keyboard" {' "  multiboot2 /boot/absd-kernel $$line dev-vm" '  boot' '}' > build/usb-keyboard-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-usb-keyboard-$$name.iso build/usb-keyboard-$$name-iso >/dev/null 2>&1; \
	done
	CARGO_TARGET_DIR=build/usb-keyboard-smp-target cargo rustc --bin absd-kernel --features smp-user-test -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
	mkdir -p build/usb-keyboard-combo-user-iso/boot/grub
	cp build/usb-keyboard-smp-target/debug/absd-kernel build/usb-keyboard-combo-user-iso/boot/absd-kernel
	sha256sum build/usb-keyboard-smp-target/debug/absd-kernel > build/usb-keyboard-combo-user-kernel.txt
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD USB refuses SMP user mode" {' '  multiboot2 /boot/absd-kernel smp-user-test usb-keyboard dev-vm' '  boot' '}' > build/usb-keyboard-combo-user-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-usb-keyboard-combo-user.iso build/usb-keyboard-combo-user-iso >/dev/null 2>&1

.PHONY: usb-keyboard-test
usb-keyboard-test: usb-keyboard-iso
	python3 -I scripts/usb-keyboard-test.py "$(QEMU)"

# NIC qualification ISOs (docs/NETWORK.md): the reflector boot, the same
# boot with an out-of-ring receive head injected into the device, and with
# the transmit-hold fixture released when carrier returns, or never.
net-iso: build fault-qualification-build
	@set -eu; for phase in probe:'net-probe' fault:'net-probe nic-ring-fault' hold:'net-probe nic-tx-hold' stuck:'net-probe nic-tx-hold-stuck'; do \
	  name=$${phase%%:*}; line=$${phase#*:}; \
	  case $$name in fault|hold|stuck) kernel=$(FAULT_KERNEL) ;; *) kernel=$(KERNEL) ;; esac; \
  mkdir -p build/net-$$name-iso/boot/grub; cp $$kernel build/net-$$name-iso/boot/absd-kernel; \
	  printf '%s\n' 'set timeout=0' 'menuentry "ABSD NIC qualification" {' "  multiboot2 /boot/absd-kernel $$line dev-vm" '  boot' '}' > build/net-$$name-iso/boot/grub/grub.cfg; \
	  $(BOOT_ISO) -o build/absd-net-$$name.iso build/net-$$name-iso >/dev/null 2>&1; \
	done

# The e1000 under QEMU: link up, the frame calls' refusals, a host harness
# on `-netdev dgram` checking byte-exact reflection and that 1515..1518-byte
# frames are refused (scripts/nic-reflect.py); the same boot with the link
# down before the probe (granted, nothing on the wire, recovered when the
# harness raises the link); then a device head register outside its ring
# disabling the NIC; then the link down with the transmit-hold fixture: a
# bound without carrier is a link outcome and is released when carrier
# returns, and a hold that never releases disables the NIC as a device
# outcome; then a `net-probe` boot with no NIC.
# Measurement only, not a gate (docs/NETWORK.md, "Limits"): times the first
# frame the guest receives after the probe's RCTL write, at send delays of
# 0, 500, 900 and 1100 ms after the guest's hello. Prints one JSON line each.
nic-cold-rx-measure: net-iso
	@set -eu; for delay in 0 500 900 1100; do \
	  timeout 120s python3 -I scripts/nic-cold-rx.py build/nic-cold-rx-$$delay $$delay $(QEMU) -m 256 -display none -no-reboot -no-shutdown \
	    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -cdrom build/absd-net-probe.iso; \
	done

net-test: net-iso
	@set -eu; common="$(QEMU) -display none -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04"; \
	log=build/net-probe.serial.log; \
	timeout 180s python3 -I scripts/nic-reflect.py build/net-probe-sockets "$$log" $$common -cdrom build/absd-net-probe.iso; \
	grep -q '^NIC CONTROLLER pci=[0-9a-f:.]* vendor=8086 device=100e mac=52:54:00:12:34:56$$' $$log; \
	grep -qx 'NETWORK LINK OK rx_descriptors=32 tx_descriptors=16 buffer_bytes=2048' $$log; \
	grep -qx 'NIC REFUSALS OK' $$log; \
	grep -qx 'NIC PROBE BACKEND e1000' $$log; \
	grep -qx 'NIC RX REFUSED length=1515' $$log; grep -qx 'NIC RX REFUSED length=1518' $$log; \
	grep -qx 'NIC PROBE REFLECTED frames=38 largest=1514 ignored=0 rx_frames=39 rx_refused=3 tx_frames=39' $$log; \
	grep -qx 'NIC PROBE OK' $$log; \
	grep -qx 'NET status=0 frames=0 processes=0 cells=0 pipes=0' $$log; \
	grep -qx 'NIC STATS rx_frames=39 rx_refused=3 rx_missed=0 tx_frames=39 tx_refused=5 tx_errors=0 flags=1' $$log; \
	grep -qx 'NET WORKLOAD OK' $$log; grep -qx 'ABSD BOOT OK' $$log; \
	python3 -I scripts/check-nic-exit-stop.py $$log $$log.body; log=$$log.body; \
	if grep -q 'PANIC\|KERNEL FAULT\|NIC DISABLED\|NIC PROBE LINK\|NIC TX HOLD\|NIC PROBE TX' $$log; then echo "net-test: unexpected output matching 'PANIC\|KERNEL FAULT\|NIC DISABLED\|NIC PROBE LINK\|NIC TX HOLD\|NIC PROBE TX' in $$log" >&2; exit 1; fi; \
	log=build/net-linkdown.serial.log; \
	timeout 180s python3 -I scripts/nic-reflect.py --link-down build/net-linkdown-sockets "$$log" $$common -cdrom build/absd-net-probe.iso; \
	grep -q '^NIC CONTROLLER pci=[0-9a-f:.]* vendor=8086 device=100e mac=52:54:00:12:34:56$$' $$log; \
	grep -qx 'NIC LINK DOWN AT PROBE rx_descriptors=32 tx_descriptors=16 buffer_bytes=2048' $$log; \
	grep -qx 'NIC PROBE LINK DOWN mac=52:54:00:12:34:56' $$log; grep -qx 'NIC PROBE LINK UP' $$log; \
	grep -qx 'NIC RX REFUSED length=1515' $$log; grep -qx 'NET status=0 frames=0 processes=0 cells=0 pipes=0' $$log; \
	grep -qx 'NIC REFUSALS OK' $$log; \
	grep -qx 'NIC PROBE BACKEND e1000' $$log; \
	grep -qx 'NIC PROBE REFLECTED frames=38 largest=1514 ignored=0 rx_frames=39 rx_refused=3 tx_frames=40' $$log; \
	grep -qx 'NIC PROBE OK' $$log; \
	grep -qx 'NIC STATS rx_frames=39 rx_refused=3 rx_missed=0 tx_frames=40 tx_refused=5 tx_errors=0 flags=1' $$log; \
	grep -qx 'NET WORKLOAD OK' $$log; grep -qx 'ABSD BOOT OK' $$log; \
	python3 -I scripts/check-nic-exit-stop.py $$log $$log.body; log=$$log.body; \
	if grep -q 'PANIC\|KERNEL FAULT\|NIC DISABLED\|NIC UNAVAILABLE\|NETWORK LINK OK\|NIC TX HOLD\|NIC PROBE TX' $$log; then echo "net-test: unexpected output matching 'PANIC\|KERNEL FAULT\|NIC DISABLED\|NIC UNAVAILABLE\|NETWORK LINK OK\|NIC TX HOLD\|NIC PROBE TX' in $$log" >&2; exit 1; fi; \
	log=build/net-fault.serial.log; rm -f "$$log"; status=0; \
	timeout 60s $$common -cdrom build/absd-net-fault.iso -serial file:$$log -nic user,model=e1000 >/dev/null 2>&1 || status=$$?; \
	test "$$status" -eq 3; \
	grep -qx 'NIC RING FAULT INJECTED rdh=35' $$log; \
	grep -qx 'NIC DISABLED reason=rx-head-outside-ring head=35 latch=software-disabled rx-tx-stop=requested bme-readback=clear' $$log; \
	grep -qx 'NIC FAIL CLOSED OK' $$log; \
	grep -qx 'NIC STATS rx_frames=0 rx_refused=0 rx_missed=0 tx_frames=0 tx_refused=0 tx_errors=0 flags=2' $$log; \
	grep -qx 'NET WORKLOAD OK' $$log; \
	if grep -q 'NIC TX HOLD\|NIC PROBE TX\|path=e1000-exit\|NIC DISABLED reason=exit' $$log; then echo "net-test: unexpected transmit-hold output in $$log" >&2; exit 1; fi; \
	log=build/net-txhold.serial.log; \
	timeout 180s python3 -I scripts/nic-reflect.py --tx-hold build/net-txhold-sockets "$$log" $$common -cdrom build/absd-net-hold.iso; \
	grep -q '^NIC TX HOLD FIXTURE ARMED mode=release kind=\(tctl\|software\)$$' $$log; \
	grep -qx 'NIC LINK DOWN AT PROBE rx_descriptors=32 tx_descriptors=16 buffer_bytes=2048' $$log; \
	grep -q '^NIC PROBE TX HELD held_ticks=[0-9]* refused_ticks=\([0-9]\|[1-4][0-9]\)$$' $$log; \
	grep -qx 'NIC PROBE TX RELEASED tx_frames=2 tx_errors=1' $$log; \
	grep -qx 'NIC STATS rx_frames=0 rx_refused=0 rx_missed=0 tx_frames=2 tx_refused=0 tx_errors=1 flags=1' $$log; \
	grep -qx 'NET WORKLOAD OK' $$log; grep -qx 'ABSD BOOT OK' $$log; \
	python3 -I scripts/check-nic-exit-stop.py $$log $$log.body; log=$$log.body; \
	if grep -q 'PANIC\|KERNEL FAULT\|NIC DISABLED' $$log; then echo "net-test: unexpected output matching 'PANIC\|KERNEL FAULT\|NIC DISABLED' in $$log" >&2; exit 1; fi; \
	log=build/net-txstuck.serial.log; \
	timeout 180s python3 -I scripts/nic-reflect.py --tx-hold-stuck build/net-txstuck-sockets "$$log" $$common -cdrom build/absd-net-stuck.iso; \
	grep -q '^NIC TX HOLD FIXTURE ARMED mode=stuck kind=\(tctl\|software\)$$' $$log; \
	grep -qx 'NIC LINK DOWN AT PROBE rx_descriptors=32 tx_descriptors=16 buffer_bytes=2048' $$log; \
	grep -q '^NIC PROBE TX HELD held_ticks=[0-9]* refused_ticks=\([0-9]\|[1-4][0-9]\)$$' $$log; \
	grep -qx 'NIC DISABLED reason=tx-timeout latch=software-disabled rx-tx-stop=requested bme-readback=clear tx=outcome-unknown' $$log; \
	grep -qx 'NIC PROBE TX STUCK DISABLED tx_errors=2' $$log; \
	grep -qx 'NIC STATS rx_frames=0 rx_refused=0 rx_missed=0 tx_frames=0 tx_refused=0 tx_errors=2 flags=2' $$log; \
	grep -qx 'NET WORKLOAD OK' $$log; \
	if grep -q 'PANIC\|KERNEL FAULT\|path=e1000-exit\|NIC DISABLED reason=exit' $$log; then echo "net-test: unexpected output matching 'PANIC\|KERNEL FAULT' in $$log" >&2; exit 1; fi; \
	log=build/net-absent.serial.log; rm -f "$$log"; status=0; \
	timeout 60s $$common -cdrom build/absd-net-probe.iso -serial file:$$log -nic none >/dev/null 2>&1 || status=$$?; \
	test "$$status" -eq 7; \
	grep -qx 'NIC UNAVAILABLE Absent' $$log; grep -qx 'init: FAILED at no NIC generation=none phase=mode-7' $$log; \
	grep -qx 'NET WORKLOAD FAILED' $$log; if grep -q 'NETWORK LINK OK\|ABSD BOOT OK\|NIC TX HOLD\|NIC PROBE TX\|path=e1000-exit\|NIC DISABLED' $$log; then echo "net-test: unexpected output matching 'NETWORK LINK OK\|ABSD BOOT OK\|NIC TX HOLD\|NIC PROBE TX\|path=e1000-exit\|NIC DISABLED' in $$log" >&2; exit 1; fi; \
	echo 'net-test: NETWORK LINK OK, refusals, byte-exact reflection, oversize refused, link down at the probe granted and recovered, ring fault disables the NIC, transmit bound without carrier held and released, stuck hold disabled, absent NIC refused'

durable-reader-test:
	@scripts/durable-reader-test.sh "$(QEMU)"

# Init-brokered spawning (docs/BROKER.md): refusals, narrowed authority,
# nested requesters, and reclamation when a requester ends.
broker-test:
	@scripts/broker-test.sh "$(QEMU)"

# spawn_image (syscall 31): a child from an image in the caller's memory,
# and every refusal with its exact error and no leak (docs/PROCESS-STARTUP.md).
spawn-image-test:
	@scripts/spawn-image-test.sh "$(QEMU)"

elf-matrix-test:
	@scripts/elf-matrix-test.sh "$(QEMU)"

spawn-image-rollback-test:
	@scripts/spawn-image-rollback-test.sh "$(QEMU)"

disclosure-probe-test:
	@scripts/disclosure-probe-test.sh "$(QEMU)"

# One durable boot ISO per step word: the external workload ELF runs with
# the block device and a step cell, and `durable=N` selects what it does.
# Booting is left to scripts/durable-boot.sh so a harness can preserve the
# backing image across abrupt stops and fresh boots.
durable-iso: override export ABSD_DURABLE_IMAGE := 1
durable-iso: external-build
	$(if $(DURABLE_MODULE),python3 -I scripts/igner-ram-iso.py --refuse-private "$(DURABLE_MODULE)")
	mkdir -p build/durable/iso-$(DURABLE_STEP)/boot/grub
	cp $(EXTERNAL_KERNEL) build/durable/iso-$(DURABLE_STEP)/boot/absd-kernel
	$(if $(DURABLE_MODULE),@test "$$(realpath -- "$(DURABLE_MODULE)")" != "$$(realpath -m -- build/durable/iso-$(DURABLE_STEP)/boot/absd-operator.img)" || { echo 'durable-iso: module source is the staging destination' >&2; exit 1; })
	rm -f build/durable/iso-$(DURABLE_STEP)/boot/absd-operator.img build/durable/iso-$(DURABLE_STEP)/boot/batches.bin
	$(if $(DURABLE_MODULE),python3 -I scripts/ram_module.py "$(DURABLE_MODULE)" build/durable/iso-$(DURABLE_STEP)/boot/absd-operator.img)
	$(if $(DURABLE_BATCH_INPUT),test -n "$(filter 1 2 3 6,$(DURABLE_STEP))" && cp "$(DURABLE_BATCH_INPUT)" build/durable/iso-$(DURABLE_STEP)/boot/batches.bin)
	printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD durable step" {' '  $(DURABLE_BOOT_LINE)' $(if $(DURABLE_MODULE),'  module2 /boot/absd-operator.img absd-block') $(if $(DURABLE_BATCH_INPUT),'  module2 /boot/batches.bin absd-import-batches') '  boot' '}' > build/durable/iso-$(DURABLE_STEP)/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(DURABLE_ISO) build/durable/iso-$(DURABLE_STEP)
	$(MAKE) --no-print-directory linux-l2-iso-check ISO=$(DURABLE_ISO)
	@echo "durable-iso: $(DURABLE_ISO)"

# Prints the durable ISO's boot line for the given DURABLE_STEP/DURABLE_OPTIONS.
durable-boot-line:
	@printf '%s\n' '$(DURABLE_BOOT_LINE)'

shell-iso: build
	mkdir -p build/shell-iso/boot/grub
	cp $(KERNEL) build/shell-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD shell" {' '  multiboot2 /boot/absd-kernel shell dev-vm' '  boot' '}' > build/shell-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-shell.iso build/shell-iso

# An interactive session over a serial socket: scripts/shell-session.py
# sends each command only after the shell prompts for it, so the console
# read path really blocks, and the kernel checks reclamation at the end.
shell-test: shell-iso
	@set -eu; output="build/shell.serial.log"; rm -f "$$output" build/shell.sock; status=0; \
	$(QEMU) -cdrom build/absd-shell.iso -display none -chardev socket,id=con,path=build/shell.sock,server=on,wait=on -serial chardev:con -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 & qemu=$$!; \
	python3 -I scripts/shell-session.py build/shell.sock $$output 'hello-b' 'exit7' 'sleeper 30' 'bogus' 'trap' '' 'jobs' 'sleeper 5 &' 'sleeper 30' 'jobs' 'wait' 'exit7 |' 'sleeper 100000 &' 'kill 2' 'kill 9' 'wait' 'quit' || { kill $$qemu 2>/dev/null; exit 1; }; \
	wait $$qemu || status=$$?; \
	grep -qx 'user-B: hello from ELF userspace' $$output; \
	grep -qx 'shell: hello-b exited 0' $$output; \
	grep -qx 'user-exit7: exiting nonzero' $$output; grep -qx 'shell: exit7 exited 7' $$output; \
	grep -qx 'user-sleeper: slept for the requested ticks' $$output; grep -qx 'shell: sleeper exited 0' $$output; \
	grep -q 'shell: unknown program bogus$$' $$output; \
	grep -qx 'shell: trap faulted vector 6' $$output; \
	grep -q 'shell: no jobs$$' $$output; \
	grep -q 'shell: started sleeper as job 1 (pid [0-9]*)$$' $$output; \
	grep -q 'job 1: sleeper pid [0-9]* finished$$' $$output; \
	grep -q 'shell: job 1 (sleeper) exited 0$$' $$output; \
	test "$$(grep -cx 'user-exit7: exiting nonzero' $$output)" -eq 2; \
	grep -q 'shell: captured 28 bytes from exit7$$' $$output; \
	grep -q 'shell: killed job 2$$' $$output; grep -q 'shell: no job 9$$' $$output; \
	grep -q 'shell: job 2 (sleeper) killed$$' $$output; \
	grep -q 'USER KILLED pid=[0-9]* by=2$$' $$output; \
	grep -q 'shell: bye$$' $$output; \
	grep -qx 'USER INIT STARTED' $$output; grep -qx 'INIT SPAWN OK' $$output; \
	grep -qx 'INIT REAP OK' $$output; grep -qx 'USERSPACE BOOTSTRAP OK' $$output; \
	test "$$(grep -o '> ' $$output | wc -l)" -ge 18; \
	grep -q '^SHELL SESSION status=0 frames=0 console_reads=[0-9]*/[1-9][0-9]* dropped=0$$' $$output; \
	grep -qx 'SHELL SESSION OK' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'shell-test: scripted shell session passed (build/shell.serial.log)'

# #185: the production kernel's no-option boot (root grub.cfg, an exactly
# empty command line) is the authority-free console shell. Its spawn is
# refused unless the shell's table is exactly one console handle; from the
# session, the machine, NIC and block probes reach no authority; `quit`
# ends the boot cleanly. A test-init suite PASS cannot substitute.
.PHONY: production-default-test
production-default-test: iso
	@set -eu; output="build/production-default.serial.log"; rm -f "$$output" build/production-default.sock; status=0; \
	$(QEMU) -cdrom $(ISO) -display none -chardev socket,id=con,path=build/production-default.sock,server=on,wait=on -serial chardev:con -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 & qemu=$$!; \
	python3 -I scripts/shell-session.py build/production-default.sock $$output 'hello-b' 'machine-probe' 'nic-probe' 'block-probe' 'quit' || { kill $$qemu 2>/dev/null; exit 1; }; \
	wait $$qemu || status=$$?; \
	test "$$(grep -cx 'SHELL AUTHORITY handles=1 kinds=console' $$output)" -eq 1; \
	if grep -q 'SHELL AUTHORITY REFUSED\|INIT PROFILE REFUSED\|init: spawning demonstration programs' $$output; then echo 'production-default-test: refusal or suite output' >&2; exit 1; fi; \
	grep -qx 'user-B: hello from ELF userspace' $$output; grep -q 'shell: hello-b exited 0$$' $$output; \
	grep -q 'shell: machine-probe exited 1$$' $$output; \
	grep -q '^NIC PROBE FAILED at ' $$output; grep -q 'shell: nic-probe exited 1$$' $$output; \
	grep -q 'shell: spawn failed: Invalid$$' $$output; \
	grep -q 'shell: bye$$' $$output; \
	grep -qx 'USER INIT STARTED' $$output; grep -qx 'INIT SPAWN OK' $$output; \
	grep -qx 'INIT REAP OK' $$output; grep -qx 'USERSPACE BOOTSTRAP OK' $$output; \
	grep -qx 'SHELL SESSION OK' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'production-default-test: no-option production boot ran the authority-free shell (build/production-default.serial.log)'
	@set -eu; dir=build/production-kernel-only-iso; output="build/production-kernel-only.serial.log"; \
	mkdir -p "$$dir/boot/grub"; cp $(KERNEL) "$$dir/boot/absd-kernel"; \
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD production shell, kernel-only AP" {' '  multiboot2 /boot/absd-kernel shell smp-kernel-only' '  boot' '}' > "$$dir/boot/grub/grub.cfg"; \
	$(BOOT_ISO) -o build/absd-production-kernel-only.iso "$$dir" >/dev/null 2>&1; \
	rm -f "$$output" build/production-kernel-only.sock; status=0; \
	$(QEMU) -smp 2 -cdrom build/absd-production-kernel-only.iso -display none -chardev socket,id=con,path=build/production-kernel-only.sock,server=on,wait=on -serial chardev:con -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 & qemu=$$!; \
	python3 -I scripts/shell-session.py build/production-kernel-only.sock $$output 'hello-b' 'machine-probe' 'quit' || { kill $$qemu 2>/dev/null; exit 1; }; \
	wait $$qemu || status=$$?; \
	grep -qx 'SMP AP KERNEL ONLY ONLINE' $$output; \
	test "$$(grep -cx 'SHELL AUTHORITY handles=1 kinds=console' $$output)" -eq 1; \
	grep -q 'shell: hello-b exited 0$$' $$output; grep -q 'shell: machine-probe exited 1$$' $$output; \
	grep -qx 'INIT REAP OK' $$output; grep -qx 'SHELL SESSION OK' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	if grep -q 'INIT PROFILE REFUSED\|init: spawning demonstration programs\|ABSD PANIC:\|KERNEL FAULT' $$output; then echo 'production-default-test: kernel-only session refused or ran the suite' >&2; exit 1; fi; \
	if [ "$$status" -ne 3 ]; then echo "production kernel-only shell: unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo 'production-default-test: production shell with the kernel-only AP passed (build/production-kernel-only.serial.log)'

debug: suite-iso
	rm -f build/qemu-debug.log
	@set -eu; status=0; \
	$(QEMU) -cdrom $(SUITE_ISO) -display none -serial stdio -no-reboot -no-shutdown -d int,cpu_reset -D build/qemu-debug.log -device isa-debug-exit,iobase=0xf4,iosize=0x04 || status=$$?; \
	if [ "$$status" -ne 3 ]; then echo "unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	test -s build/qemu-debug.log; echo 'debug: QEMU interrupt trace at build/qemu-debug.log'

# ACPI table reading, MADT topology, FADT reset/S5 and opt-in S5 power-off
# on q35 TCG (scripts/acpi-test.sh, docs/x86-acpi-20261015/RESULT.md).
.PHONY: acpi-test
acpi-test: iso suite-iso
	cargo test --lib -- acpi::
	sh scripts/acpi-test.sh $(ISO) $(SUITE_ISO)

smoke: suite-iso
	@set -eu; output="build/smoke.serial.log"; rm -f "$$output"; \
	host_before=$$(date +%s); \
	$(QEMU) -cdrom $(SUITE_ISO) -display none -serial file:$$output -no-reboot -no-shutdown -rtc base=utc -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	host_after=$$(date +%s); \
	wall=$$(sed -n 's/^WALL CLOCK OK seconds=\([0-9][0-9]*\) advanced=[1-9][0-9]*$$/\1/p' $$output); \
	test -n "$$wall"; test "$$wall" -ge "$$((host_before - 2))"; test "$$wall" -le "$$((host_after + 2))"; \
	grep -qx 'ABI VERSION OK n=2' $$output; \
	grep -q '^FRAME STATS OK tracked=[1-9][0-9]* free=[1-9][0-9]* allocated=[1-9][0-9]* limit=none mapped=6[4-9]$$' $$output; \
	grep -qx 'ABSD KERNEL BOOT' $$output; grep -qx 'ABSD BOOT OK' $$output; \
	grep -q '^FRAMEBUFFER CONSOLE OK width=[0-9]* height=[0-9]* ' $$output; \
	grep -q '^allocated frame 0: 0x[0-9a-f]*$$' $$output; \
	grep -q '^paging entry frame: 0x[0-9a-f]*$$' $$output; \
	grep -qx 'PAGE MAP OK' $$output; \
	grep -qx 'IDT BREAKPOINT OK' $$output; \
	grep -qx 'IDT FAULT STACKS OK nmi=ist3 machine-check=ist4 probe=hostile-rsp' $$output; \
	grep -q '^TIMER OK ticks=[1-9][0-9]*$$' $$output; \
	grep -qx 'HEAP OK' $$output; \
	grep -q '^SPAWN EXHAUSTION frames_per_process=[1-9][0-9]*$$' $$output; grep -qx 'SPAWN EXHAUSTION OK' $$output; \
	grep -qx 'PROCESS MODEL OK' $$output; \
	grep -qx 'SPAWN OK pid=1 parent=0 program=init' $$output; \
	grep -qx 'USER INIT STARTED' $$output; grep -qx 'USERSPACE BOOTSTRAP OK' $$output; \
	grep -qx 'SPAWN OK pid=2 parent=1 program=hello-a' $$output; \
	grep -qx 'SPAWN OK pid=5 parent=1 program=fault' $$output; \
	grep -qx 'user-A: hello from ELF userspace' $$output; test "$$(grep -cx 'user-B: hello from ELF userspace' $$output)" -eq 1; \
	grep -qx 'init: captured child output through a pipe' $$output; \
	grep -qx 'init: cancellation verified' $$output; \
	grep -qx 'init: bounded transfers verified' $$output; \
	grep -qx 'MULTI HANDLE SPAWN OK' $$output; \
	grep -qx 'user-multi-handle: full 64-entry read-only vector verified' $$output; \
	grep -qx 'PIPE INFO OK' $$output; \
	grep -qx 'CHILD CONSOLE RIGHTS OK' $$output; \
	grep -qx 'HANDLE TRANSFER OK' $$output; grep -qx 'PIPE CELL COMPOSE OK' $$output; \
	grep -qx 'HANDLE LIFETIME STRESS OK' $$output; \
	grep -qx 'PROCESS HANDLE REAP OK' $$output; grep -qx 'PROCESS RIGHTS OK' $$output; \
	grep -qx 'WAIT ANY PARENTAGE OK' $$output; \
	grep -qx 'WAIT ANY PID OK' $$output; grep -qx 'ORPHAN ADOPTION OK' $$output; \
	grep -qx 'ADOPTION HANDLE PRESSURE OK' $$output; \
	grep -qx 'INIT REAPER OK' $$output; \
	grep -qx 'SUPERVISOR OBSERVED FAULT' $$output; \
	grep -qx 'SUPERVISOR REPLACEMENT SPAWNED' $$output; \
	grep -qx 'SUPERVISOR RECONCILE OK' $$output; \
	grep -qx 'SUPERVISOR CLOSURE OK' $$output; \
	grep -qx 'SUPERVISOR RESTART OK' $$output; \
	grep -qx 'SUPERVISOR GRACEFUL STOP OK' $$output; \
	grep -qx 'GRACEFUL STOP OK' $$output; \
	grep -qx 'SUPERVISOR STOP FALLBACK OK' $$output; \
	grep -qx 'SUPERVISOR TIMED WAIT OK' $$output; \
	grep -qx 'FORCED STOP OK' $$output; \
	grep -qx 'SUPERVISOR RECLAIM OK' $$output; \
	grep -qx 'SUPERVISOR ESCALATION OK' $$output; \
	grep -qx 'SUPERVISOR RESOURCE REFUSAL OK' $$output; \
	grep -qx 'SERVICE GENERATION OK' $$output; \
	grep -qx 'REQUEST IDENTITY OK' $$output; \
	grep -qx 'CONDITIONAL SERVICE UPDATE OK' $$output; \
	grep -qx 'RECOVERY NOT PERFORMED OK' $$output; \
	grep -qx 'RESTART BEFORE RECOVERY OK' $$output; \
	grep -qx 'RECOVERY RECONCILE OK' $$output; \
	grep -qx 'NO DOUBLE APPLY OK' $$output; \
	grep -qx 'RECOVERY NORMAL COMPLETION OK' $$output; \
	grep -qx 'SERVICE STATE SURVIVES RESTART OK' $$output; \
	grep -qx 'RECOVERY REPLACEMENT REFUSED' $$output; \
	grep -qx 'RECOVERY RESOURCE REFUSAL OK' $$output; \
	grep -qx 'SERVICE RECOVERY OK' $$output; \
	grep -qx 'CLIENT GENERATION CONTRACT OK' $$output; \
	grep -qx 'CLIENT SERVICE OBJECTS STABLE OK' $$output; \
	grep -qx 'CLIENT GENERATION CHANGE OK' $$output; \
	grep -qx 'STALE GENERATION REFUSED OK' $$output; \
	grep -qx 'CLIENT RETRY NOT PERFORMED OK' $$output; \
	grep -qx 'CLIENT RECONCILE COMPLETED OK' $$output; \
	grep -qx 'CLIENT NO DOUBLE APPLY OK' $$output; \
	grep -qx 'CLIENT NORMAL COMPLETION OK' $$output; \
	grep -qx 'CLIENT SURVIVES SERVICE RESTART OK' $$output; \
	grep -qx 'MULTI GENERATION SERVICE OK' $$output; \
	grep -qx 'CLIENT SERVICE UNAVAILABLE OK' $$output; \
	grep -qx 'CLIENT SERVICE RESUME OK' $$output; \
	grep -qx 'RECOVERY HEADROOM PRESERVED OK' $$output; \
	grep -qx 'RECOVERY HEADROOM EXHAUSTED OK' $$output; \
	grep -q '^SERVICE CLIENT COMPLETE pid=[1-9][0-9]* generations=9$$' $$output; \
	test "$$(grep -c '^CLIENT SERVICE START generation=[1-9] pid=[1-9][0-9]* request=[1-9][0-9]*$$' $$output)" -eq 9; \
	grep -q '^SERVICE INSTANCE service=test generation=[1-7] pid=[1-9][0-9]* request=[1-9][0-9]*$$' $$output; \
	grep -q '^SERVICE START service=test generation=[1-7] pid=[1-9][0-9]* request=[1-9][0-9]*$$' $$output; \
	test "$$(grep -c '^SERVICE INSTANCE service=test generation=[1-7] pid=[1-9][0-9]* request=[1-9][0-9]*$$' $$output)" -eq 8; \
	test "$$(grep -c '^SERVICE START service=test generation=[1-7] pid=[1-9][0-9]* request=[1-9][0-9]*$$' $$output)" -eq 8; \
	restart_line="$$(grep -n '^RESTART BEFORE RECOVERY OK$$' $$output | cut -d: -f1)"; \
	reconcile_line="$$(grep -n '^RECOVERY RECONCILE OK$$' $$output | cut -d: -f1)"; \
	refused_line="$$(grep -n '^RECOVERY REPLACEMENT REFUSED$$' $$output | cut -d: -f1)"; \
	resource_line="$$(grep -n '^RECOVERY RESOURCE REFUSAL OK$$' $$output | cut -d: -f1)"; \
	service_line="$$(grep -n '^SERVICE RECOVERY OK$$' $$output | cut -d: -f1)"; \
	test "$$restart_line" -lt "$$reconcile_line"; \
	test "$$reconcile_line" -lt "$$refused_line"; \
	test "$$refused_line" -lt "$$resource_line"; \
	test "$$resource_line" -lt "$$service_line"; \
	grep -q '^SUPERVISOR INSTANCE generation=[1-4] pid=[1-9][0-9]*$$' $$output; \
	grep -q '^WORKER START generation=[1-4] pid=[1-9][0-9]*$$' $$output; \
	grep -q '^WORKER STOP generation=3 pid=[1-9][0-9]*$$' $$output; \
	sed -n 's/^SUPERVISOR INSTANCE generation=\([0-9][0-9]*\) pid=\([0-9][0-9]*\)$$/\1 \2/p' $$output | \
	while read generation pid; do grep -qx "WORKER START generation=$$generation pid=$$pid" $$output; done; \
	sed -n 's/^WORKER START generation=\([0-9][0-9]*\) pid=\([0-9][0-9]*\)$$/\1 \2/p' $$output | \
	while read generation pid; do grep -qx "SUPERVISOR INSTANCE generation=$$generation pid=$$pid" $$output; done; \
	sed -n 's/^SERVICE INSTANCE service=test generation=\([0-9][0-9]*\) pid=\([0-9][0-9]*\) request=\([0-9][0-9]*\)$$/\1 \2 \3/p' $$output | \
	while read generation pid request; do grep -qx "SERVICE START service=test generation=$$generation pid=$$pid request=$$request" $$output; done; \
	grep -qx 'PROCESS CAPACITY OK' $$output; grep -qx 'HANDLE CAPACITY OK' $$output; grep -qx 'MACHINE RIGHT OK' $$output; \
	test "$$(grep -cx 'MACHINE REQUEST REFUSED pid=1 error=-1' $$output)" -eq 6; \
	test "$$(grep -cx 'MACHINE REQUEST REFUSED pid=1 error=-9' $$output)" -eq 3; \
	probes="$$(sed -n 's/^SPAWN OK pid=\([0-9][0-9]*\) parent=1 program=machine-probe$$/\1/p' $$output)"; \
	test "$$(printf '%s\n' $$probes | wc -l)" -eq 2; \
	unarmed="$$(printf '%s\n' $$probes | sed -n 1p)"; restart_only="$$(printf '%s\n' $$probes | sed -n 2p)"; \
	test "$$(grep -cx "MACHINE REQUEST REFUSED pid=$$unarmed error=-9" $$output)" -eq 5; \
	test "$$(grep -cx "MACHINE REQUEST REFUSED pid=$$restart_only error=-9" $$output)" -eq 3; \
	test "$$(grep -cx "MACHINE REQUEST REFUSED pid=$$restart_only error=-1" $$output)" -eq 2; \
	if grep -q '^MACHINE RECOVER RESET' $$output; then echo "smoke: unexpected MACHINE RECOVER RESET in $$output" >&2; exit 1; fi; \
	grep -qx 'OBJECT CAPACITY OK' $$output; \
	grep -qx 'USER STACK GROW OK' $$output; \
	grep -qx 'STACK GROW pages=1031' $$output; \
	grep -qx 'STACK GROW ISOLATION OK' $$output; \
	grep -qx 'USER HEAP ALLOC OK' $$output; \
	grep -qx 'ADDRESS SPACE ISOLATION OK' $$output; \
	grep -qx 'INPUT STREAM OK' $$output; \
	grep -qx 'hello from userspace buffer' $$output; \
	grep -qx 'READONLY USER BUFFER OK' $$output; \
	grep -qx 'SYSCALL NEGATIVE CONTROLS OK' $$output; grep -qx 'SYSCALL ABI OK' $$output; \
	grep -qx 'USER MEMORY VALIDATION OK' $$output; \
	grep -qx 'OBJECT TABLES EMPTY OK' $$output; \
	grep -qx 'PROCESS HANDLE ISOLATION OK' $$output; \
	grep -qx 'USER EXIT pid=2 status=0' $$output; grep -qx 'USER EXIT pid=3 status=0' $$output; \
	grep -qx 'USER EXIT pid=4 status=7' $$output; \
	grep -q '^USER FAULT pid=5 vector=14 address=0x[0-9a-f]* error=0x0000000000000007$$' $$output; \
	grep -q '^USER FAULT pid=6 vector=6 address=0x[0-9a-f]* error=0x0000000000000000$$' $$output; \
	grep -q '^USER FAULT pid=7 vector=13 address=0x[0-9a-f]* error=0x0000000000000000$$' $$output; \
	test "$$(grep -cx 'user-fpu: xmm state preserved' $$output)" -eq 2; \
	grep -qx 'init: demonstration outcomes verified' $$output; \
	grep -qx 'init: spawn capacity bounded and reaped' $$output; \
	grep -qx 'init: lifecycle stress complete' $$output; \
	grep -qx 'USER EXIT pid=1 status=0' $$output; \
	if grep -q 'must not appear' $$output; then echo "smoke: unexpected output matching 'must not appear' in $$output" >&2; exit 1; fi; \
	grep -qx 'user-heap: map/unmap verified' $$output; \
	grep -qx 'user-cell: conditional transitions verified' $$output; \
	test "$$(grep -c '^user-shared: racer [123] done' $$output)" -eq 3; \
	grep -qx 'user-readonly: write right correctly withheld' $$output; \
	grep -qx 'user-watcher: observed the cell reach its stop mark' $$output; \
	grep -qx 'init: pipe stream verified' $$output; \
	grep -qx 'user-sleeper: slept for the requested ticks' $$output; \
	grep -qx 'init: timed waits verified' $$output; \
	grep -q '^USER FAULT pid=[0-9]* vector=14 address=0x0000008010000000 error=0x0000000000000004$$' $$output; \
	grep -q '^FRAMES baseline=[0-9]* peak=[0-9]* final=[0-9]* spawns=[0-9]* reaps=[0-9]* maps=[0-9]* unmaps=[0-9]* cells=0 transitions=[0-9]*/[0-9]* cell_waits=[0-9]*/[0-9]* pipes=0 pipe_io=[0-9]*/[0-9]* pipe_waits=[0-9]*/[0-9]* sleeps=[0-9]* timeouts=13 idle=[1-9][0-9]* ticks=[0-9]* kstack_peak=[0-9]*/[0-9]*$$' $$output; \
	grep -qx 'PROCESS EXIT OK' $$output; grep -qx 'PROCESS FAULT ISOLATION OK' $$output; \
	grep -qx 'USER PREEMPTION OK' $$output; \
	grep -qx 'SPAWN OK' $$output; grep -qx 'SPAWN BOUNDED OK' $$output; grep -qx 'REAP OK' $$output; \
	grep -qx 'PROCESS RECLAIM OK' $$output; grep -qx 'PROCESS STRESS OK' $$output; \
	grep -qx 'USER PROCESSES OK' $$output; \
	grep -qx 'USER SCHEDULER OK' $$output; \
	if [ "$${status:-0}" -ne 3 ]; then echo "unexpected QEMU exit: $${status:-0}" >&2; exit 1; fi; \
	echo 'smoke: process lifecycle suite passed (build/smoke.serial.log)'

# Deliberately disable one enforcement boundary at a time. The ordinary boot
# oracle must reject every mutant by the suite check its cfg disables:
# scripts/boot-mutant-verdict.py pins each one's QEMU status and serial lines,
# and refuses an escape, a vacuous INIT PROFILE REFUSED, a hang, or a failure
# elsewhere. Build trees and ISOs are disposable, while the small serial
# logs remain as diagnostics until `make clean`.
mutants:
	@set -eu; mkdir -p build/mutants; \
	for mutant in absd_mutant_no_rights_check absd_mutant_free_any_owner absd_mutant_ignore_writable; do \
		( scratch="$$(mktemp -d $${TMPDIR:-/tmp}/absd-mutant.XXXXXX)"; \
		  trap 'rm -rf "$$scratch"' EXIT INT TERM; \
		  CARGO_TARGET_DIR="$$scratch/target" RUSTFLAGS="--cfg $$mutant" \
		    $(KERNEL_CARGO) rustc --features test-init --bin absd-kernel -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1; \
		  mkdir -p "$$scratch/iso/boot/grub"; \
		  cp "$$scratch/target/debug/absd-kernel" "$$scratch/iso/boot/absd-kernel"; \
		  printf '%s\n' 'set timeout=0' 'menuentry "ABSD suite mutant" {' '  multiboot2 /boot/absd-kernel suite dev-vm' '  boot' '}' > "$$scratch/iso/boot/grub/grub.cfg"; \
		  $(BOOT_ISO) -o "$$scratch/mutant.iso" "$$scratch/iso" >/dev/null 2>&1; \
		  log="build/mutants/$$mutant.serial.log"; rm -f "$$log"; status=0; \
		  timeout 30s $(QEMU) -cdrom "$$scratch/mutant.iso" -display none -serial "file:$$log" -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
		  python3 -I scripts/boot-mutant-verdict.py "$$mutant" "$$status" "$$log" ); \
	done

# AMD-Vi discovery and the DMA seam (#111): each mutant disables one
# refusal in src/ivrs.rs or src/dma_policy.rs, or (strict_overlap) refuses
# the one accepted alias shape, or (broad_alias, plain_overlap) restores the
# overlaps increment 2 first accepted; pci_raw_bme disables the pure guard
# function `pci::write32` calls (the writer itself is kernel-only). The host
# tests must fail for every one. The kernel-side amdvi_claim_disabled
# mutant is exercised by acpi-test instead (lane record). The VT-d ones
# (#117) cover the table, the plan, one unit's sequence, the session over
# every unit (admission before any write, tables before translation,
# rollback, per-function grants, invalidation on revoke, idle units
# blocked), queued invalidation, the extended names and the target scope.
# The five absd_mutant_bind_* mutants (src/bind_admit.rs, src/bind_plan.rs)
# break the binding planner's arming rules: arm despite a refusal, offer the
# uncontained route when containment is unavailable, accept a selection
# without the profile, count the development profile as contained, and
# report a bus-master clear that was not written.
.PHONY: iommu-mutants
iommu-mutants:
	python3 -I scripts/iommu-mutants.py

# Memory-object experiment (docs/MEMORY-OBJECTS.md): each omitted rule must
# fail its named host test. Feature build; not part of `check`.
.PHONY: memory-object-mutants
memory-object-mutants:
	python3 -I scripts/memory-object-mutants.py

# The memory-object experiment's three-process boot test and its
# creator-exit run (docs/MEMORY-OBJECTS.md). Single-CPU boots: the facility
# refuses every call in a boot with an application processor. Not part of
# `check`; needs QEMU through the admitted wrapper.
.PHONY: memory-object-test
memory-object-test:
	mkdir -p build/memory-object-test
	ABSD_USER_MEMORY_OBJECT=1 sh scripts/build-user.sh build/memory-object-test/user
	: > build/memory-object-test/empty
	printf 'creator-exit\n' > build/memory-object-test/creator-exit
	for run in three-process creator-exit; do \
		if [ "$$run" = three-process ]; then input=build/memory-object-test/empty; else input=build/memory-object-test/creator-exit; fi; \
		$(MAKE) --no-print-directory external-test EXTERNAL_KERNEL_FEATURES=memory-object-experiment EXTERNAL_USER_ELF="$(abspath build/memory-object-test/user/mem_object_test.elf)" EXTERNAL_INPUT="$(abspath $$input)" EXTERNAL_EXPECTED="$(abspath tests/memory-object/$$run.expected)" || exit 1; \
		cp build/external.serial.log build/memory-object-test/$$run.serial.log; \
		python3 -I scripts/check-memory-object-serial.py $$run build/memory-object-test/$$run.serial.log || exit 1; \
	done

# Native JIT authority, private and shared W^X transitions. Single-CPU only;
# not part of `check`; needs QEMU through the admitted wrapper.
.PHONY: shared-exec-memory-test
shared-exec-memory-test:
	mkdir -p build/shared-exec-memory-test
	ABSD_USER_MEMORY_OBJECT=1 ABSD_USER_EXECUTABLE_MEMORY=1 sh scripts/build-user.sh build/shared-exec-memory-test/user
	printf 'exec-memory\n' > build/shared-exec-memory-test/input
	$(MAKE) --no-print-directory external-test EXTERNAL_KERNEL_FEATURES=executable-memory-experiment EXTERNAL_USER_ELF="$(abspath build/shared-exec-memory-test/user/mem_object_test.elf)" EXTERNAL_INPUT="$(abspath build/shared-exec-memory-test/input)" EXTERNAL_EXPECTED="$(abspath tests/executable-memory/expected)"
	cp build/external.serial.log build/shared-exec-memory-test/serial.log
	python3 -I scripts/check-executable-memory-serial.py build/shared-exec-memory-test/serial.log

.PHONY: device-wait-test
device-wait-test:
	python3 -I scripts/test-device-wait.py

# Every behavioural bypass of the shared xHCI event consumer must fail to
# compile (module privacy); see scripts/test-xhci-credit-privacy.py.
.PHONY: xhci-credit-privacy
xhci-credit-privacy:
	python3 -I scripts/test-xhci-reuse.py
	python3 -I scripts/test-xhci-credit-privacy.py --work build/xhci-credit-privacy

# Each omitted guard of the shared xHCI interrupt-credit gate must fail a
# host test. Per-site wiring mutants live in scripts/models/xhci-rearm.py.
# Compile the same no_std modules and test filters directly. None uses the
# embedded user images that a full Cargo build would rebuild for every cfg.
.PHONY: xhci-credit-mutants
# Firmware reset-read window (src/firmware_window.rs) and the bounded legacy
# restart (src/acpi.rs): each mutant drops one guarantee and must fail a
# host test. A separate target directory per mutant: Cargo judges staleness
# by mtime, and RUSTFLAGS changes must not reuse the control's objects.
.PHONY: firmware-window-mutants
firmware-window-mutants:
	@set -eu; dir=build/firmware-window-mutants; mkdir -p "$$dir"; \
	CARGO_TARGET_DIR="$$dir/control" cargo test --lib -- firmware_window acpi::tests::legacy >"$$dir/control.log" 2>&1; \
	grep -Eq '^test result: ok[.] [1-9][0-9]* passed' "$$dir/control.log"; \
	for mutant in absd_mutant_firmware_window_unreserved absd_mutant_firmware_window_short \
		absd_mutant_firmware_window_image_unchecked absd_mutant_legacy_reset_no_notice \
		absd_mutant_legacy_reset_unbounded; do \
		log="$$dir/$$mutant.log"; \
		if CARGO_TARGET_DIR="$$dir/$$mutant" RUSTFLAGS="--cfg $$mutant" \
			cargo test --lib -- firmware_window acpi::tests::legacy >"$$log" 2>&1; then \
			echo "firmware-window-mutants: $$mutant survived ($$log)" >&2; exit 1; \
		fi; \
		grep -q '^test result: FAILED' "$$log" || { echo "firmware-window-mutants: $$mutant did not reach a test verdict ($$log)" >&2; exit 1; }; \
		echo "firmware-window-mutants: $$mutant killed by $$(grep -c '^test .* FAILED$$' "$$log") test(s)"; \
	done

xhci-credit-mutants:
	@set -eu; dir=build/xhci-credit-mutants; mkdir -p "$$dir"; \
	build_test() { \
		{ printf '%s\n' '#![no_std]' '#[macro_use] extern crate std;'; \
		  for m in pci_interrupt xhci_irq xhci_ring xhci_legacy; do \
			printf '#[path = "src/%s.rs"] pub mod %s;\n' "$$m" "$$m"; \
		  done; } | rustc --edition=2024 --test -C opt-level=2 - "$$@"; \
	}; \
	build_test -o "$$dir/control"; \
	"$$dir/control" xhci_irq:: xhci_ring:: xhci_legacy:: >"$$dir/control.log"; \
	grep -Eq '^test result: ok[.] [1-9][0-9]* passed' "$$dir/control.log"; \
	for mutant in absd_mutant_xhci_credit_no_rearm_bypass absd_mutant_xhci_credit_no_final_rescan \
		absd_mutant_xhci_credit_stale_baseline absd_mutant_xhci_credit_keep_generation \
		absd_mutant_xhci_credit_excuse_unproven absd_mutant_xhci_credit_ready_unproven \
		absd_mutant_xhci_credit_streak_refusal absd_mutant_xhci_credit_ack_after_erdp \
		absd_mutant_xhci_layout_overlap_unchecked absd_mutant_xhci_walk_reserved_unchecked; do \
		log="$$dir/$$mutant.log"; \
		build_test --cfg "$$mutant" -o "$$dir/$$mutant"; \
		if "$$dir/$$mutant" xhci_irq:: xhci_ring:: xhci_legacy:: >"$$log" 2>&1; then \
			echo "xhci-credit-mutants: $$mutant survived ($$log)" >&2; exit 1; \
		fi; \
		grep -q '^test result: FAILED' "$$log" || { echo "xhci-credit-mutants: $$mutant did not reach a test verdict ($$log)" >&2; exit 1; }; \
		echo "xhci-credit-mutants: $$mutant killed by $$(grep -c '^test .* FAILED$$' "$$log") test(s)"; \
	done

# A missing Stop event must not block retirement, a stale event must not
# complete or consume a successor's completion, and an unexpected completion
# code must not become stale.
.PHONY: xhci-slot-mutants
xhci-slot-mutants:
	@set -eu; mkdir -p build/xhci-slot-mutants; \
	for mutant in absd_mutant_xhci_require_stop_event absd_mutant_xhci_credit_stale_td \
		absd_mutant_xhci_drop_stop_code_guard absd_mutant_xhci_stale_after_reuse; do \
		log="build/xhci-slot-mutants/$$mutant.log"; \
		if CARGO_TARGET_DIR="build/xhci-slot-mutants/target-$$mutant" RUSTFLAGS="--cfg $$mutant" \
			cargo test --lib -- xhci_slots:: >"$$log" 2>&1; then \
			echo "xhci-slot-mutants: $$mutant survived ($$log)" >&2; exit 1; \
		fi; \
		grep -q '^test result: FAILED' "$$log" || { echo "xhci-slot-mutants: $$mutant did not reach a test verdict ($$log)" >&2; exit 1; }; \
		echo "xhci-slot-mutants: $$mutant killed by $$(grep -c '^test .* FAILED$$' "$$log") test(s)"; \
	done

# The AMDVI HANDOFF check in acpi-test must be able to fail: a kernel built
# with absd_mutant_amdvi_claim_disabled prints the unobserved IOMMU state as
# values (`iommu-en=0 translation=none`), and acpi-test must reject it.
# Not part of check (it repeats acpi-test's boots); lane evidence for #111.
.PHONY: amdvi-handoff-mutant
amdvi-handoff-mutant: suite-iso
	@set -eu; scratch="$$(mktemp -d $${TMPDIR:-/tmp}/absd-amdvi-mutant.XXXXXX)"; \
	trap 'rm -rf "$$scratch"' EXIT INT TERM; \
	CARGO_TARGET_DIR="$$scratch/target" RUSTFLAGS="--cfg absd_mutant_amdvi_claim_disabled" \
	  $(KERNEL_CARGO) rustc --bin absd-kernel -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1; \
	mkdir -p "$$scratch/run/build/iso/boot"; cp "$$scratch/target/debug/absd-kernel" "$$scratch/run/build/iso/boot/absd-kernel"; \
	mkdir -p "$$scratch/run/build/suite-iso/boot"; cp $(SUITE_KERNEL) "$$scratch/run/build/suite-iso/boot/absd-kernel"; \
	mkdir -p build/amdvi-handoff-mutant; log="$$PWD/build/amdvi-handoff-mutant/acpi-test.log"; \
	if (cd "$$scratch/run" && sh "$(CURDIR)/scripts/acpi-test.sh" none "$(CURDIR)/$(SUITE_ISO)") >"$$log" 2>&1; then \
	  echo "amdvi-handoff-mutant: survived ($$log)" >&2; exit 1; fi; \
	grep -q 'live IOMMU state not printed as unobserved' "$$log" || { echo "amdvi-handoff-mutant: failed for another reason ($$log)" >&2; exit 1; }; \
	echo "amdvi-handoff-mutant: killed by acpi-test ($$(tail -1 "$$log"))"

# AMD-Vi enforce test (#111 increment 3): one domain for QEMU's `edu`,
# every other DeviceID blocked. Needs a QEMU whose IVRS the backend admits
# (QEMU 10.2.1 under the registered quirk; 8.2.2 is refused on EFRSup), so
# it is not part of check: the ISO builds anywhere, the boot runs with
# QEMU=<10.2.1 binary> (lane record).
.PHONY: broker-reclaim-host-test
broker-reclaim-host-test:
	python3 -I scripts/test-broker-reclaim.py

.PHONY: served-stop-deadline-host-test
served-stop-deadline-host-test:
	python3 -I scripts/test-served-stop-deadline.py

.PHONY: mwm-peer-retirement-host-test
mwm-peer-retirement-host-test:
	python3 -I scripts/test-mwm-peer-retirement.py

.PHONY: sound-release-reset-host-test
sound-release-reset-host-test:
	python3 -I scripts/test-sound-release-reset.py

.PHONY: xhci-recovery-clock-host-test
xhci-recovery-clock-host-test:
	python3 -I scripts/test-xhci-recovery-clock.py
	python3 -I scripts/test-xhci-reuse.py

.PHONY: amdvi-edu-timeout-host-test
amdvi-edu-timeout-host-test:
	python3 -I scripts/test-amdvi-edu-timeout.py

.PHONY: ahci-write-outcome-host-test
ahci-write-outcome-host-test:
	python3 -I scripts/test-ahci-write-outcome.py

# Uses a linked Multiboot kernel and same-toolchain host libraries.
.PHONY: portable-recovery-host-test
portable-recovery-host-test:
	python3 -IB scripts/test-portable-recovery.py "$(ABSD_PLATFORM_SOURCE)" "$(PORTABLE_KERNEL_ELF)" "$(KERNEL_HOST_LIB)" "$(PLATFORM_HOST_LIB)"

amdvi-enforce-iso: build
	mkdir -p build/amdvi-enforce-iso/boot/grub
	cp $(KERNEL) build/amdvi-enforce-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AMD-Vi enforce test" {' '  multiboot2 /boot/absd-kernel amdvi-enforce-test' '  boot' '}' > build/amdvi-enforce-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-amdvi-enforce.iso build/amdvi-enforce-iso >/dev/null 2>&1
	sha256sum $(KERNEL) build/absd-amdvi-enforce.iso

# The oracle's boot word (amdvi-oracle INTERFACE.md v2), for the producer's
# protocol smoke (scripts/amdvi-oracle-smoke.py); the oracle builds its own.
amdvi-oracle-iso: build
	mkdir -p build/amdvi-oracle-iso/boot/grub
	cp $(KERNEL) build/amdvi-oracle-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AMD-Vi oracle" {' '  multiboot2 /boot/absd-kernel amdvi-oracle=1' '  boot' '}' > build/amdvi-oracle-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-amdvi-oracle.iso build/amdvi-oracle-iso >/dev/null 2>&1
	sha256sum $(KERNEL) build/absd-amdvi-oracle.iso

.PHONY: vtd-enforce-iso
# Closed Q35/EDU software test (#117), not an ordinary or physical boot.
vtd-enforce-iso: build
	mkdir -p build/vtd-enforce-iso/boot/grub
	cp $(KERNEL) build/vtd-enforce-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD VT-d Q35 test" {' '  multiboot2 /boot/absd-kernel vtd-enforce-test' '  boot' '}' > build/vtd-enforce-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-vtd-enforce.iso build/vtd-enforce-iso >/dev/null 2>&1
	sha256sum $(KERNEL) build/absd-vtd-enforce.iso

.PHONY: amdvi-enforce-test
amdvi-enforce-test:
	sh scripts/amdvi-enforce-test.sh build/absd-amdvi-enforce.iso

# #123: the AHCI controller at 00:07.0 as the second contained target. The
# enforce boot's self-check (scripts/amdvi-enforce-test.sh EXPECT=ahci) and
# the oracle smoke's two-device-ahci mode (scripts/amdvi-oracle-smoke.py),
# both with `ahci-disk=$(AHCI_SERIAL)`. Not part of check, as above.
amdvi-enforce-ahci-iso: build
	mkdir -p build/amdvi-enforce-ahci-iso/boot/grub
	cp $(KERNEL) build/amdvi-enforce-ahci-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AMD-Vi enforce test, AHCI target" {' '  multiboot2 /boot/absd-kernel amdvi-enforce-test ahci-disk=$(AHCI_SERIAL)' '  boot' '}' > build/amdvi-enforce-ahci-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-amdvi-enforce-ahci.iso build/amdvi-enforce-ahci-iso >/dev/null 2>&1
	sha256sum $(KERNEL) build/absd-amdvi-enforce-ahci.iso

amdvi-oracle-ahci-iso: build
	mkdir -p build/amdvi-oracle-ahci-iso/boot/grub
	cp $(KERNEL) build/amdvi-oracle-ahci-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD AMD-Vi oracle, AHCI target" {' '  multiboot2 /boot/absd-kernel amdvi-oracle=1 ahci-disk=$(AHCI_SERIAL)' '  boot' '}' > build/amdvi-oracle-ahci-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-amdvi-oracle-ahci.iso build/amdvi-oracle-ahci-iso >/dev/null 2>&1
	sha256sum $(KERNEL) build/absd-amdvi-oracle-ahci.iso

# The Igner bring-up ISO (docs/hardware/IGNER-CONTAINMENT.md): the read-only
# physical kernel, without contain-qemu-fixture, one menu entry per step. The
# census supplies addresses for the subsequent GRUB entries. Leave placeholders
# unless the operator explicitly selects endpoints for this diagnostic ISO.
IGNER_AHCI ?= ADDRESS
IGNER_RTL8125 ?= ADDRESS
IGNER_ISO := build/absd-igner-bringup.iso
.PHONY: igner-iso
igner-iso: physical-build
	rm -rf build/igner-iso
	mkdir -p build/igner-iso/boot/grub
	cp $(PHYSICAL_KERNEL) build/igner-iso/boot/absd-kernel
	printf '%s\n' 'insmod all_video' 'set timeout=-1' 'set default=0' \
	  'menuentry "1 Census: IOMMU on, nothing armed" {' '  multiboot2 /boot/absd-kernel dma-contain=none halt-on-exit' '  boot' '}' \
	  'menuentry "3a Read disk serial: check ADDRESS (no disk selected)" {' '  multiboot2 /boot/absd-kernel block-probe dma-contain=ahci@$(IGNER_AHCI) ahci-disk=none-selected dma-contain-check halt-on-exit' '  boot' '}' \
	  'menuentry "3b Forbidden-transfer test: check ADDRESS and edit SERIAL" {' '  multiboot2 /boot/absd-kernel block-probe dma-contain=ahci@$(IGNER_AHCI) ahci-disk=SERIAL dma-contain-check halt-on-exit' '  boot' '}' \
	  'menuentry "4 Network: check ADDRESS and start peer reflector" {' '  multiboot2 /boot/absd-kernel net-probe dma-contain=rtl8125@$(IGNER_RTL8125) net-rtl8125 halt-on-exit' '  boot' '}' \
	  > build/igner-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(IGNER_ISO) build/igner-iso >/dev/null 2>&1
	@sha256sum $(IGNER_ISO) $(PHYSICAL_KERNEL)

# Igner served from RAM (experimental profile, docs/hardware/IGNER-CONTAINMENT.md
# "Served boot from RAM"): the served kernel of external-build (the platform
# passes EXTERNAL_USER_ELF=sshd.elf FILE_SERVER_ELF LOGD_ELF and
# EXTERNAL_KERNEL_FEATURES through scripts/served_kernel.py, ABSD_LOCAL_CONSOLE=1)
# with the operator image as the Multiboot2 module `absd-block`. The kernel
# names no AHCI target and no disk: the image lives in RAM and the SATA
# controller never gets a DMA domain. Writes vanish at halt.
IGNER_RAM_IMAGE ?=
IGNER_RAM_RECEIPT ?=
IGNER_PLATFORM ?=
IGNER_RAM_OUTPUT ?= build/igner-private
IGNER_RAM_ISO = $(IGNER_RAM_OUTPUT)/absd-igner-ram.iso
.PHONY: igner-ram-iso
igner-ram-iso: export ABSD_IGNER_IDENTITY = 1
igner-ram-iso: external-build
	python3 -I scripts/igner-ram-iso.py --kernel "$(EXTERNAL_KERNEL)" \
	  --image "$(IGNER_RAM_IMAGE)" --personalization-receipt "$(IGNER_RAM_RECEIPT)" \
	  --platform "$(IGNER_PLATFORM)" --output-dir "$(IGNER_RAM_OUTPUT)" --nic "$(IGNER_RTL8125)"

# Operator-mode containment (docs/superpowers/specs/2026-11-04-amdvi-operator-design.md).
# Q10 fixtures only: this kernel carries contain-qemu-fixture, which no
# physical ISO does. scripts/amdvi-operator-smoke.py names the boot lines.
OPERATOR_TARGET := build/operator/target
OPERATOR_KERNEL := $(OPERATOR_TARGET)/debug/absd-kernel
.PHONY: amdvi-operator-build amdvi-operator-iso
amdvi-operator-build:
	CARGO_TARGET_DIR=$(OPERATOR_TARGET) $(KERNEL_CARGO) rustc --bin absd-kernel --features contain-qemu-fixture -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-no-pie
OPERATOR_LINE ?= dma-contain=none
OPERATOR_ISO ?= build/absd-amdvi-operator.iso
amdvi-operator-iso:
	rm -rf build/operator-iso
	mkdir -p build/operator-iso/boot/grub
	cp $(OPERATOR_KERNEL) build/operator-iso/boot/absd-kernel
	printf '%s\n' 'insmod all_video' 'set timeout=0' 'menuentry "ABSD AMD-Vi operator" {' '  multiboot2 /boot/absd-kernel $(OPERATOR_LINE)' '  boot' '}' > build/operator-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o $(OPERATOR_ISO) build/operator-iso >/dev/null 2>&1

.PHONY: amdvi-enforce-ahci-iso amdvi-oracle-ahci-iso amdvi-enforce-ahci-test
amdvi-enforce-ahci-test:
	EXPECT=ahci sh scripts/amdvi-enforce-test.sh build/absd-amdvi-enforce-ahci.iso

clean:
	rm -rf build

# Small scheduler experiment, no disks/network or RT admission syscall.
.PHONY: rt-test rt-iso
rt-iso: fpu-build
	mkdir -p build/rt-iso/boot/grub
	cp build/fpu/target/debug/absd-kernel build/rt-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD RT experiment" {' '  multiboot2 /boot/absd-kernel rt-test dev-vm' '  boot' '}' > build/rt-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-rt.iso build/rt-iso >/dev/null 2>&1

rt-test: rt-iso
	@set -eu; status=0; \
	timeout 30s $(QEMU) -cdrom build/absd-rt.iso -display none -serial file:build/rt.serial.log -no-reboot -no-shutdown -nic none -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	test "$$status" -eq 3; \
	python3 -I scripts/check-rt.py build/rt.serial.log

.PHONY: rt-class-iso rt-class-run rt-class-test
rt-class-iso: fpu-build
	mkdir -p build/rtc-iso/boot/grub
	cp build/fpu/target/debug/absd-kernel build/rtc-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD bounded RT class" {' '  multiboot2 /boot/absd-kernel rt-class dev-vm' '  boot' '}' > build/rtc-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-rtc.iso build/rtc-iso >/dev/null 2>&1

rt-class-run: rt-class-iso
	@set -eu; status=0; \
	timeout 60s $(QEMU) -cdrom build/absd-rtc.iso -display none -serial file:build/rtc.serial.log -no-reboot -no-shutdown -nic none -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	test "$$status" -eq 3

rt-class-test: rt-class-run
	python3 -I scripts/check-rt-class.py build/rtc.serial.log

# Neither PID 1 nor the served boot authorizes machine_recover: in an
# explicit test-init boot init hands a recover-only handle to a child, and the child's
# request resets the machine. With -no-reboot and without -no-shutdown QEMU
# turns both a reset and a triple fault into exit 0. Require the Q35 ACPI
# attempt and reject fallback/distress markers before checking that status
# (a debug-exit halt is 3; a pause ends at the host timeout with 124).
machine-recover-iso:
	CARGO_TARGET_DIR=build/machine-recover/target $(KERNEL_CARGO) rustc --features test-init,acpi-reset-qemu --bin absd-kernel -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1
	python3 -I scripts/check-init-profile.py --kernel test build/machine-recover/target/debug/absd-kernel
	mkdir -p build/machine-recover-iso/boot/grub
	cp build/machine-recover/target/debug/absd-kernel build/machine-recover-iso/boot/absd-kernel
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD machine recover right" {' '  multiboot2 /boot/absd-kernel machine-recover-test acpi-reset-qemu dev-vm' '  boot' '}' > build/machine-recover-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-machine-recover.iso build/machine-recover-iso >/dev/null 2>&1

machine-recover-test: machine-recover-iso
	@set -eu; output="build/machine-recover.serial.log"; worker="build/machine-recover.worker.log"; rm -f "$$output" "$$worker"; status=0; \
	timeout 60s $(QEMU) -machine q35 -cdrom build/absd-machine-recover.iso -display none -serial file:$$output -no-reboot -nic none -device isa-debug-exit,iobase=0xf4,iosize=0x04 >"$$worker" 2>&1 || status=$$?; \
	if grep -q 'ACPI RESET UNAVAILABLE\|ACPI RESET RETURNED\|ACPI RESET REFUSED\|ABSD RESTART\|ABSD PANIC\|KERNEL FAULT vector=' "$$output" "$$worker"; then echo "machine-recover-test: reset fallback or kernel distress in $$output or $$worker" >&2; exit 1; fi; \
	grep -qx 'ACPI RESET ATTEMPT port=0xcf9 value=0x0f' "$$output"; \
	grep -qx 'MACHINE RECOVER TEST handing recover-only handle' $$output; \
	probe="$$(sed -n 's/^SPAWN OK pid=\([0-9][0-9]*\) parent=1 program=machine-probe$$/\1/p' $$output)"; \
	test -n "$$probe"; test "$$probe" -ne 1; \
	grep -qx "MACHINE RECOVER RESET pid=$$probe" $$output; \
	test "$$(grep -c '^MACHINE RECOVER RESET' $$output)" -eq 1; \
	if grep -q '^SERVED SHUTDOWN\|^SERVED RECOVERY BEGIN\|^SERVED RECOVERY RESET' $$output; then echo "machine-recover-test: unexpected served-boot init marker in $$output" >&2; exit 1; fi; \
	grep -q '^SERVED RECOVERY CENSUS processes=2 ' $$output; \
	if grep -q 'ABSD BOOT OK\|USER EXIT pid=1 \|init: FAILED' $$output; then echo "machine-recover-test: boot ended other than by the reset in $$output" >&2; exit 1; fi; \
	if [ "$$status" -ne 0 ]; then echo "machine-recover-test: unexpected QEMU exit: $$status" >&2; exit 1; fi; \
	echo "machine-recover-test: recover-only handle reached ACPI reset attempt from pid $$probe (QEMU exit 0)"

# UP handoff and BSP-only negative controls. The two-CPU QEMU boot leaves the
# application processor parked; it establishes no SMP execution claim.
.PHONY: smp-up-prep-test
smp-up-prep-test: build fpu-build
	sh scripts/check-bsp-only.sh
	sh scripts/check-smp-up-prep.sh $(KERNEL) build/smp-up-prep $(SUITE_KERNEL)

# FPU/MXCSR process isolation (docs/HOSTILE-USERSPACE.md). KVM only: QEMU TCG
# never raises #XM for an unmasked SSE exception, so the fault case cannot be
# exercised there and the boot would fail rather than pass without it.
.PHONY: init-profile-test fpu-build fpu-iso fpu-test fpu-mutants
init-profile-test:
	@mkdir -p build
	@set -eu; scratch="$$(mktemp -d build/init-profile.XXXXXX)"; \
	  trap 'rm -rf "$$scratch"' EXIT INT TERM; \
	  python3 -I scripts/test-init-cache-isolation.py --work "$$scratch/run"

FPU_QEMU = $(QEMU) -enable-kvm -cpu host -display none -no-reboot -no-shutdown -nic none -device isa-debug-exit,iobase=0xf4,iosize=0x04
FPU_GRUB = printf '%s\n' 'set timeout=0' 'menuentry "ABSD fpu-test" {' '  multiboot2 /boot/absd-kernel fpu-test dev-vm' '  boot' '}'

fpu-build:
	CARGO_TARGET_DIR=build/fpu/target $(KERNEL_CARGO) rustc --features test-init --bin absd-kernel -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1

# B3: console-write retry through the real trap and scheduler. The suite
# kernel with the test-only fixture forcing console-write refusals
# (src/console_retry_fixture.rs, user/src/test_init/console_retry.rs).
.PHONY: console-retry-build console-retry-test
console-retry-build:
	CARGO_TARGET_DIR=build/console-retry/target $(KERNEL_CARGO) rustc --features console-retry-fixture --bin absd-kernel -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1

console-retry-test: console-retry-build
	@set -eu; mkdir -p build/console-retry-iso/boot/grub; \
	cp build/console-retry/target/debug/absd-kernel build/console-retry-iso/boot/absd-kernel; \
	printf '%s\n' 'set timeout=0' 'menuentry "ABSD console retry (test-init)" {' '  multiboot2 /boot/absd-kernel suite' '  boot' '}' > build/console-retry-iso/boot/grub/grub.cfg; \
	$(BOOT_ISO) -o build/absd-console-retry.iso build/console-retry-iso; \
	output="build/console-retry.serial.log"; rm -f "$$output"; status=0; \
	timeout 600s $(QEMU) -cdrom build/absd-console-retry.iso -display none -serial file:$$output -no-reboot -no-shutdown -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 || status=$$?; \
	python3 -I scripts/check-console-retry.py "$$output"; \
	if [ "$$status" -ne 3 ]; then echo "console-retry-test: unexpected QEMU exit: $$status" >&2; exit 1; fi

fpu-iso: fpu-build
	mkdir -p build/fpu-iso/boot/grub
	cp build/fpu/target/debug/absd-kernel build/fpu-iso/boot/absd-kernel
	$(FPU_GRUB) > build/fpu-iso/boot/grub/grub.cfg
	$(BOOT_ISO) -o build/absd-fpu.iso build/fpu-iso >/dev/null 2>&1

fpu-test: fpu-iso
	@set -eu; test -r /dev/kvm -a -w /dev/kvm || { echo 'fpu-test: needs KVM (/dev/kvm); TCG cannot deliver #XM' >&2; exit 1; }; \
	output="build/fpu.serial.log"; rm -f "$$output"; status=0; \
	timeout 60s $(FPU_QEMU) -cdrom build/absd-fpu.iso -serial file:$$output >/dev/null 2>&1 || status=$$?; \
	test "$$status" -eq 3; \
	python3 -I scripts/check-fpu.py $$output

# Each mutant must be rejected for its own reason: the restore skip by an
# isolation task observing its peer's state, the dirty fresh image by a witness.
fpu-mutants:
	@set -eu; test -r /dev/kvm -a -w /dev/kvm || { echo 'fpu-mutants: needs KVM (/dev/kvm)' >&2; exit 1; }; \
	mkdir -p build/mutants; \
	for pair in absd_mutant_skip_fpu_restore:CORRUPTED absd_mutant_fresh_fpu_dirty:CONTAMINATED; do \
		mutant=$${pair%%:*}; evidence=$${pair#*:}; \
		( scratch="$$(mktemp -d $${TMPDIR:-/tmp}/absd-mutant.XXXXXX)"; \
		  trap 'rm -rf "$$scratch"' EXIT INT TERM; \
		  CARGO_TARGET_DIR="$$scratch/target" RUSTFLAGS="--cfg $$mutant" \
		    $(KERNEL_CARGO) rustc --features test-init --bin absd-kernel -- -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1; \
		  mkdir -p "$$scratch/iso/boot/grub"; \
		  cp "$$scratch/target/debug/absd-kernel" "$$scratch/iso/boot/absd-kernel"; \
		  $(FPU_GRUB) > "$$scratch/iso/boot/grub/grub.cfg"; \
		  $(BOOT_ISO) -o "$$scratch/mutant.iso" "$$scratch/iso" >/dev/null 2>&1; \
		  log="build/mutants/$$mutant.serial.log"; rm -f "$$log"; status=0; \
		  timeout 60s $(FPU_QEMU) -cdrom "$$scratch/mutant.iso" -serial "file:$$log" >/dev/null 2>&1 || status=$$?; \
		  if python3 -I scripts/check-fpu.py "$$log" 2>/dev/null; then \
		    echo "fpu-mutants: $$mutant escaped the FPU oracle" >&2; exit 1; \
		  fi; \
		  grep -q "fpu-mxcsr: .*$$evidence" "$$log" || { echo "fpu-mutants: $$mutant rejected without $$evidence evidence" >&2; exit 1; }; \
		  echo "fpu-mutants: $$mutant rejected by $$evidence (qemu status $$status)" ); \
	done

# Focused authority/lifecycle regressions; explicit acceptance, outside make check.
.PHONY: capability-authority-test capability-mutants authority-effect-test authority-effect-mutants borrower-lifecycle-model-test authority-handle-pressure-test
capability-authority-test:
	@sh scripts/capability-authority-test.sh "$(QEMU)"
capability-mutants:
	@sh scripts/capability-mutants.sh "$(QEMU)"
authority-effect-test:
	@sh scripts/authority-effect-test.sh "$(QEMU)"
authority-effect-mutants:
	@sh scripts/authority-effect-mutants.sh "$(QEMU)"

# Host-only: authority-trace incarnation identity and end closure (D1).
.PHONY: authority-trace-mutants
authority-trace-mutants:
	@sh scripts/authority-trace-mutants.sh
borrower-lifecycle-model-test:
	@python3 -I tests/borrower_lifecycle_model.py
authority-handle-pressure-test:
	@sh scripts/authority-handle-pressure.sh "$(PRESSURE_OUTPUT)" "$(PRESSURE_LIBRARY)"

# Compare preserved producer traces. Both VMs must have passed their own oracle.
.PHONY: semantic-differential
semantic-differential:
	@test -n "$(X86_TRACE)" && test -n "$(ARM_TRACE)" && test -n "$(DIFF_RESULT)"
	python3 -I scripts/semantic-differential.py --x86 "$(X86_TRACE)" --arm "$(ARM_TRACE)" --output "$(DIFF_RESULT)"

# Bounded ARM virtual-platform build; qualification stays explicit.
.PHONY: arm64-build arm64-smp-build arm64-weak-memory-test portability-x86-test portability-markers-test
arm64-build:
	sh scripts/build-arm64.sh
arm64-smp-build:
	ABSD_ARM_FEATURES=arm64-smp-qualification sh scripts/build-arm64.sh
arm64-weak-memory-test:
	python3 -I scripts/models/arm64-weak-memory.py --output "$(or $(WEAK_MEMORY_RESULT),build/arm64/weak-memory.json)"
# GICv3 and the GICv2 regression on QEMU virt (docs/ARM64.md): both images
# first, then one vCPU under each version, the refusal controls, and two
# and four vCPUs; TCG by default, ARM64_GIC_ARGS adds e.g. --accel hvf --full-smp.
.PHONY: arm64-gic-test
arm64-gic-test:
	sh scripts/build-arm64.sh
	ABSD_ARM_BUILD=$(CURDIR)/build/arm64-smp ABSD_ARM_FEATURES=arm64-smp-qualification sh scripts/build-arm64.sh
	python3 -I scripts/arm64-gic-qualify.py --image build/arm64/kernel.img --smp-image build/arm64-smp/kernel.img \
	    --work "$(or $(ARM64_GIC_WORK),build/arm64-gic)" $(ARM64_GIC_ARGS)
portability-x86-test:
	sh scripts/portability-x86-test.sh
# Record contract (docs/OPERATOR-OBSERVATIONS.md): outcome host tests and mutants.
.PHONY: record-contract-test
record-contract-test:
	python3 -I scripts/test-record-contract.py --work "$(or $(RECORD_CONTRACT_WORK),build/record-contract)"
# binding-observe: incarnations, binding and end causes; host tests and mutants.
.PHONY: binding-observe-test
binding-observe-test:
	python3 -I scripts/test-binding-observe.py --work "$(or $(BINDING_OBSERVE_WORK),build/binding-observe)"
# B2-F3: SPAWN_ACCOUNTED_ONLY narrows the enrolled worker before it runs; host tests, mutants.
.PHONY: spawn-accounted-only-test
spawn-accounted-only-test:
	python3 -I scripts/test-spawn-accounted-only.py --work "$(or $(SPAWN_ACCOUNTED_ONLY_WORK),build/spawn-accounted-only)"
# #231: one SPAWN ABORTED per never-published child; host tests, fence fixture, mutants.
.PHONY: spawn-aborted-test
spawn-aborted-test:
	python3 -I scripts/test-spawn-aborted.py --work "$(or $(SPAWN_ABORTED_WORK),build/spawn-aborted)"
# Host-only negative controls for the serial verdict portability-x86-test applies.
portability-markers-test:
	python3 -I scripts/test-portability-markers.py

# Host-only frame v0 gate. No emulator or external effects. Run on development-host
# with nice 19, CARGO_BUILD_JOBS<=4 and a load monitor (stop above 8).
.PHONY: check-frame-admission-host
check-frame-admission-host:
	python3 -I scripts/provenance.py check
	python3 -I scripts/test_provenance.py
	python3 -I scripts/models/rt-fixture.py
	python3 -I scripts/models/smp-lifetime.py --self-test
	python3 -I scripts/xhci-observe.py --self-test
	python3 -I scripts/test-i219-info.py
	python3 -I scripts/check-frame-admission.py
	python3 -I scripts/check-frame-admission.py --self-test
	python3 -I scripts/check-frame-admission-log.py --self-test
	cargo test --workspace --exclude absd-user --features frame-admission-v0
	cargo run --example frame_vm_qualification --features frame-admission-v0
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --features frame-admission-v0 -- -D warnings
	@mkdir -p build/frame-v0
	@if cargo check --lib --features frame-admission-v0,frame-reservation-experiment >build/frame-v0/mixed.log 2>&1; then echo 'test: mixed supported/private configuration accepted' >&2; exit 1; fi
	@grep -q 'supported frame admission cannot include private dispatch' build/frame-v0/mixed.log
	@if RUSTFLAGS='--cfg absd_mutant_frame_authority' cargo test --lib --features frame-admission-v0 frame_admission::tests::ready_is_bound_incremental_and_irreversible >build/frame-v0/authority-mutant.log 2>&1; then echo 'test: ungated authority mutant survived' >&2; exit 1; fi
	@grep -q 'test frame_admission::tests::ready_is_bound_incremental_and_irreversible ... FAILED' build/frame-v0/authority-mutant.log
	@echo 'FRAME ADMISSION HOST OK (guest gates remain separate)'
.PHONY: usb-keyboard-recovery-test
usb-keyboard-recovery-test: usb-keyboard-iso
	python3 -I scripts/usb-keyboard-recovery-test.py "$(QEMU)"
# The YY3568 first-light image (docs/arm64-first-light/README.md) and its
# QEMU virt check: the same diagnostic path with the PL011 early console,
# GICv3 and GICv2, EL1 and EL2 entry, under TCG.
.PHONY: arm64-first-light-build arm64-first-light-test
arm64-first-light-build:
	sh scripts/arm64-first-light-media.sh
arm64-first-light-test:
	ABSD_ARM_BUILD=$(CURDIR)/build/arm64-first-light-virt ABSD_ARM_FEATURES=arm64,arm64-first-light sh scripts/build-arm64.sh
	python3 -I scripts/arm64-first-light-check.py --image build/arm64-first-light-virt/kernel.img \
	    --work "$(or $(ARM64_FIRST_LIGHT_WORK),build/arm64-first-light-check)"
# The device-tree reader against real compiled trees (QEMU virt dumps, the
# YY3568 as U-Boot passes it), which live outside the repository:
# ABSD_ARM64_REAL_DTB_DIR names the directory. The tests print one line per
# tree read, which is the evidence they did not skip.
.PHONY: arm64-fdt-real-test
arm64-fdt-real-test:
	@test -n "$(ABSD_ARM64_REAL_DTB_DIR)" || { echo 'arm64-fdt-real-test: set ABSD_ARM64_REAL_DTB_DIR' >&2; exit 1; }
	ABSD_ARM64_REAL_DTB_DIR="$(ABSD_ARM64_REAL_DTB_DIR)" cargo test --lib arm64_fdt_tests -- --nocapture

.PHONY: mwm-session-test mwm-successor-test mwm-successor-iso mwm-successor-mutants
mwm-session-test:
	mkdir -p build/mwm-tests
	rustc --edition 2024 --crate-name absd_abi --crate-type rlib abi/src/lib.rs -C debuginfo=0 -o build/mwm-tests/libabsd_abi.rlib
	rustc --edition 2024 --crate-name absd_fbcon --crate-type rlib fbcon/src/lib.rs -C debuginfo=0 -o build/mwm-tests/libabsd_fbcon.rlib
	rustc --edition 2024 --test -O -D warnings user/src/mwm_session_tests.rs --extern absd_abi=build/mwm-tests/libabsd_abi.rlib --extern absd_fbcon=build/mwm-tests/libabsd_fbcon.rlib -o build/mwm-tests/session
	build/mwm-tests/session --test-threads=1
	rustc --edition 2024 -O -D warnings --crate-name absd_user --crate-type rlib user/src/mwm_client_host.rs --extern absd_abi=build/mwm-tests/libabsd_abi.rlib --extern absd_fbcon=build/mwm-tests/libabsd_fbcon.rlib -C debuginfo=0 -o build/mwm-tests/libabsd_user_host.rlib
	rustc --edition 2024 --test -O -D warnings user/src/mwm_session_client_tests.rs -L build/mwm-tests --extern absd_abi=build/mwm-tests/libabsd_abi.rlib --extern absd_user=build/mwm-tests/libabsd_user_host.rlib -o build/mwm-tests/session-client
	build/mwm-tests/session-client --test-threads=1

# absd-coord#283: the MWM session as Linux processes, built from the unchanged
# native sources. Host behavioural evidence only (host/mwm-linux/README.md).
.PHONY: mwm-linux-test
mwm-linux-test:
	mkdir -p build/mwm-linux
	rustc --edition 2024 --crate-name absd_abi --crate-type rlib abi/src/lib.rs -C debuginfo=0 -o build/mwm-linux/libabsd_abi.rlib
	rustc --edition 2024 --crate-name absd_fbcon --crate-type rlib fbcon/src/lib.rs -C debuginfo=0 -o build/mwm-linux/libabsd_fbcon.rlib
	ABSD_MWM_SUCCESSOR_SHA=$$(sha256sum user/src/bin/mwm_session_client.rs | cut -c1-64) rustc --edition 2024 --test -O -D warnings --crate-name absd_user host/mwm-linux/absd_user.rs --extern absd_abi=build/mwm-linux/libabsd_abi.rlib --extern absd_fbcon=build/mwm-linux/libabsd_fbcon.rlib -o build/mwm-linux/model-tests
	build/mwm-linux/model-tests --test-threads=1
	cargo run --example mwm_display_model --features mwm-experiment
	rustc --edition 2024 -O -D warnings --crate-name absd_user --crate-type rlib host/mwm-linux/absd_user.rs --extern absd_abi=build/mwm-linux/libabsd_abi.rlib --extern absd_fbcon=build/mwm-linux/libabsd_fbcon.rlib -C debuginfo=0 -o build/mwm-linux/libabsd_user.rlib
	ABSD_MWM_SUCCESSOR_SHA=$$(sha256sum user/src/bin/mwm_session_client.rs | cut -c1-64) rustc --edition 2024 -O -D warnings host/mwm-linux/main.rs -L build/mwm-linux --extern absd_abi=build/mwm-linux/libabsd_abi.rlib --extern absd_user=build/mwm-linux/libabsd_user.rlib -o build/mwm-linux/mwm-linux
	rm -rf build/mwm-linux/session
	python3 -I host/mwm-linux/run.py --binary build/mwm-linux/mwm-linux --output build/mwm-linux/session

mwm-successor-test:
	mkdir -p build/mwm-tests
	rustc --edition 2024 --test -O -D warnings user/src/mwm_successor_tests.rs -o build/mwm-tests/successor
	build/mwm-tests/successor --test-threads=1
	rustc --edition 2024 --crate-name absd_abi --crate-type rlib abi/src/lib.rs -C debuginfo=0 -o build/mwm-tests/libabsd_abi.rlib
	rustc --edition 2024 --test -O -D warnings user/src/keyboard_tests.rs --extern absd_abi=build/mwm-tests/libabsd_abi.rlib -o build/mwm-tests/keyboard
	build/mwm-tests/keyboard --test-threads=1
	rustc --edition 2024 --test -O -D warnings user/src/mwm_input_tests.rs --extern absd_abi=build/mwm-tests/libabsd_abi.rlib -o build/mwm-tests/input
	build/mwm-tests/input --test-threads=1

mwm-successor-mutants:
	python3 -I scripts/mwm-successor-mutants.py

mwm-successor-iso:
	sh scripts/mwm-successor-build.sh

# Operator service control (absd-coord #134): host tests and mutants.
.PHONY: service-control-test
service-control-test:
	python3 -B -I scripts/test-service-control.py --mutants

.PHONY: mwm-session-iso mwm-session-mutants mwm-session-python-test
mwm-session-python-test:
	python3 -I scripts/test_mwm_build.py -v
	python3 -I scripts/test_mwm_session_run.py -v

mwm-session-iso:
	sh scripts/mwm-session-build.sh

mwm-session-mutants: mwm-session-test
	python3 -I scripts/mwm-session-mutants.py
	python3 -I scripts/mwm-session-runner-mutants.py

# Loaded catalogs of real kernels: production keeps fault reserved, the
# session image embeds it, and no other slot moves. Both prerequisites are
# phony, so this invocation rebuilds both from the current tree first.
.PHONY: mwm-session-catalog-check
mwm-session-catalog-check: build mwm-session-iso
	@for artifact in $(KERNEL) build/session/target/debug/absd-kernel build/session/session.iso; do \
	    test -f "$$artifact" || { echo "mwm-session-catalog-check: missing $$artifact" >&2; exit 1; }; \
	done
	python3 -I scripts/check-session-catalog.py --production $(KERNEL) --session build/session/target/debug/absd-kernel
	python3 -I scripts/mwm-session-run.py --check-catalog --iso build/session/session.iso

# Host regression for the narrowly scoped first-import allowance.
.PHONY: format-deadline-test
format-deadline-test:
	mkdir -p build/format-deadline
	rustc --edition=2024 --test -D warnings user/src/format_deadline.rs -o build/format-deadline/test
	build/format-deadline/test
	python3 -I scripts/test-format-profile.py

# Dedicated #255 ordinary-profile case. The caller supplies the admitted QEMU
# wrapper/profile (512 MiB in the native plan); no builder feature is needed.
.PHONY: regions-native-test
regions-native-test:
	mkdir -p build/regions-native-test
	sh scripts/build-user.sh build/regions-native-test/user
	: > build/regions-native-test/empty
	printf '%s\n' 'REGIONS NATIVE OK data_pages=16640 leaves=33 bytes=68157440 holes=checked' > build/regions-native-test/expected
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/regions-native-test/user/regions_probe.elf)" EXTERNAL_INPUT="$(abspath build/regions-native-test/empty)" EXTERNAL_EXPECTED="$(abspath build/regions-native-test/expected)"

# Lab observer controls require an explicit fresh campaign-owned output root.
REGION_OBSERVER_WORK ?=
.PHONY: check-region-observer-host
check-region-observer-host:
	@test -n "$(REGION_OBSERVER_WORK)" && test ! -e "$(REGION_OBSERVER_WORK)" || { echo 'set REGION_OBSERVER_WORK to a fresh owned output root' >&2; exit 1; }
	mkdir -p "$(REGION_OBSERVER_WORK)"
	cargo test --lib --features regions-measurement
	cargo run --example region_observer_vm --features regions-measurement,host-fixture
	python3 -I scripts/test-region-observer-wiring.py
	python3 -I scripts/test-region-observer-summary.py
	python3 -I scripts/test-region-observer.py --work "$(REGION_OBSERVER_WORK)/compiled"
	python3 -I scripts/test-region-observer-summary-mutants.py --work "$(REGION_OBSERVER_WORK)/reader"
	python3 -I scripts/test-region-observer-transport.py --work "$(REGION_OBSERVER_WORK)/transport"


.PHONY: exec-memory-build exec-memory-test exec-memory-refused-test
exec-memory-build:
	mkdir -p build/exec-memory/user
	ABSD_USER_EXEC_MEMORY=1 sh scripts/build-user.sh build/exec-memory/user
	$(MAKE) --no-print-directory external-iso EXTERNAL_USER_ELF="$(abspath build/exec-memory/user/exec_memory.elf)" EXTERNAL_INPUT="$(abspath tests/fixtures/exec-memory/input)" EXTERNAL_EXPECTED="$(abspath tests/fixtures/exec-memory/expected)"

exec-memory-test: exec-memory-build
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/exec-memory/user/exec_memory.elf)" EXTERNAL_INPUT="$(abspath tests/fixtures/exec-memory/input)" EXTERNAL_EXPECTED="$(abspath tests/fixtures/exec-memory/expected)"
	cp build/external.serial.log build/exec-memory/serial.log

exec-memory-refused-test:
	mkdir -p build/exec-memory/user
	ABSD_USER_EXEC_MEMORY=1 sh scripts/build-user.sh build/exec-memory/user
	$(MAKE) --no-print-directory external-test EXTERNAL_USER_ELF="$(abspath build/exec-memory/user/exec_memory.elf)" EXTERNAL_INPUT="$(abspath tests/fixtures/exec-memory/plain-input)" EXTERNAL_EXPECTED="$(abspath tests/fixtures/exec-memory/refused-expected)"
	cp build/external.serial.log build/exec-memory/refused-serial.log
